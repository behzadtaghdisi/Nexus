package transport

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"net"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"nexus-tunnel/pkg/config"
	"nexus-tunnel/pkg/stealth"
)

const (
	asymFrameData   byte = 0x01
	asymFrameParity byte = 0x02

	asymTagSize    = 4
	asymBootSize   = 4
	asymNonceSize  = 8
	asymWireHdr    = asymTagSize + asymBootSize + asymNonceSize // 16 bytes
	asymPlainHdr   = 9                                          // type(1)+groupID(4)+idx(1)+K(1)+payloadLen(2)
	asymMaxPayload = 1320
)

var (
	sctpCRCTable    = crc32.MakeTable(crc32.Castagnoli)
	asymBootCounter atomic.Uint32
)

// UplinkHook allows redirecting non-spoofed Edge->Core upload frames through
// a narrow whitelisted relay (e.g. recursive DNS or dual-homed HTTP relay)
// while high-speed spoofed downloads keep arriving directly on AF_PACKET.
type UplinkHook func(encryptedFrame []byte) error

type AsymPacketConn struct {
	cfg     config.AsymL3Config
	isCore  bool
	localIP net.IP
	peerIP  net.IP
	spoof4  [][4]byte

	logicalLocal *net.UDPAddr
	logicalPeer  *net.UDPAddr

	rxFD int
	txFD int

	aead     cipher.AEAD
	tagKey   []byte
	spiKey   []byte
	bootID   uint32
	dirBit   uint64
	rxDirBit uint64
	ipID     atomic.Uint32

	txMu       sync.Mutex
	txSeq      uint64
	spoofIdx   uint64
	fecEnc     *interleavedFECEncoder
	uplinkHook UplinkHook

	rxMu     sync.Mutex
	rxBootID uint32
	replay   replayWindow64
	fecDec   *interleavedFECDecoder
	rxCh     chan []byte
	readDL   atomic.Int64
	readDLCh chan struct{}
	done     chan struct{}
	closeOne sync.Once
}

func nextAsymBootID() uint32 {
	now := uint32(time.Now().Unix())
	for {
		prev := asymBootCounter.Load()
		next := now
		if next <= prev {
			next = prev + 1
		}
		if asymBootCounter.CompareAndSwap(prev, next) {
			return next
		}
	}
}

func NewAsymPacketConn(psk string, cfg config.AsymL3Config, isCore bool) (*AsymPacketConn, error) {
	if cfg.TxCarrier == "" {
		cfg.TxCarrier = "esp50"
	}
	if cfg.RxCarrier == "" {
		cfg.RxCarrier = "udp53"
	}
	if cfg.TxPort == 0 {
		cfg.TxPort = defaultCarrierPort(cfg.TxCarrier)
	}
	if cfg.RxPort == 0 {
		cfg.RxPort = defaultCarrierPort(cfg.RxCarrier)
	}
	if cfg.WireMTU <= 0 || cfg.WireMTU > 1420 {
		cfg.WireMTU = 1360
	}
	if cfg.SpoofRotatePkts <= 0 {
		cfg.SpoofRotatePkts = 48
	}
	if cfg.FECInterleave <= 0 {
		cfg.FECInterleave = 2
	}

	peerIP := net.ParseIP(strings.TrimSpace(cfg.PeerIP)).To4()
	if peerIP == nil {
		return nil, fmt.Errorf("asym-l3: valid IPv4 peer_ip is required")
	}

	var localIP net.IP
	if cfg.LocalIP != "" {
		localIP = net.ParseIP(strings.TrimSpace(cfg.LocalIP)).To4()
	} else {
		localIP = detectOutboundIPv4(peerIP.String())
	}
	if localIP == nil {
		return nil, fmt.Errorf("asym-l3: could not determine local IPv4")
	}

	var spoof4 [][4]byte
	for _, s := range cfg.SpoofIPs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		ip := net.ParseIP(s).To4()
		if ip == nil {
			return nil, fmt.Errorf("asym-l3: invalid spoof_ip %q", s)
		}
		var a [4]byte
		copy(a[:], ip)
		spoof4 = append(spoof4, a)
	}

	pskBytes := []byte(psk)
	encKey := stealth.DeriveSubkey(pskBytes, "asym-l3-aes256-gcm")
	tagKey := stealth.DeriveSubkey(pskBytes, "asym-l3-fast-tag")
	spiKey := stealth.DeriveSubkey(pskBytes, "asym-l3-esp-spi")
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	rxFD, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM, int(htons(unix.ETH_P_IP)))
	if err != nil {
		return nil, fmt.Errorf("asym-l3: open AF_PACKET (need root/CAP_NET_RAW): %w", err)
	}
	_ = unix.SetsockoptInt(rxFD, unix.SOL_SOCKET, unix.SO_RCVBUF, 8*1024*1024)
	_ = unix.SetsockoptTimeval(rxFD, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 0, Usec: 300000})

	txFD, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err != nil {
		_ = unix.Close(rxFD)
		return nil, fmt.Errorf("asym-l3: open SOCK_RAW: %w", err)
	}
	if err := unix.SetsockoptInt(txFD, unix.IPPROTO_IP, unix.IP_HDRINCL, 1); err != nil {
		_ = unix.Close(rxFD)
		_ = unix.Close(txFD)
		return nil, fmt.Errorf("asym-l3: IP_HDRINCL: %w", err)
	}
	_ = unix.SetsockoptInt(txFD, unix.SOL_SOCKET, unix.SO_SNDBUF, 8*1024*1024)

	var dirBit, rxDirBit uint64
	if isCore {
		dirBit = 1 << 63
		rxDirBit = 0
	} else {
		dirBit = 0
		rxDirBit = 1 << 63
	}

	c := &AsymPacketConn{
		cfg:          cfg,
		isCore:       isCore,
		localIP:      localIP,
		peerIP:       peerIP,
		spoof4:       spoof4,
		logicalLocal: &net.UDPAddr{IP: localIP, Port: cfg.RxPort},
		logicalPeer:  &net.UDPAddr{IP: peerIP, Port: cfg.TxPort},
		rxFD:         rxFD,
		txFD:         txFD,
		aead:         aead,
		tagKey:       tagKey,
		spiKey:       spiKey,
		bootID:       nextAsymBootID(),
		dirBit:       dirBit,
		rxDirBit:     rxDirBit,
		rxCh:         make(chan []byte, 4096),
		readDLCh:     make(chan struct{}, 1),
		done:         make(chan struct{}),
		fecDec:       newInterleavedFECDecoder(128),
	}
	if cfg.FECData > 1 {
		c.fecEnc = newInterleavedFECEncoder(cfg.FECData, cfg.FECInterleave)
	}

	if cfg.ManageNFTEnabled() {
		filterSrc := ""
		if isCore {
			filterSrc = peerIP.String()
		}
		script := BuildAsymL3NFTScript(cfg.NFTTable, cfg.RxCarrier, cfg.RxPort, filterSrc)
		if script != "" {
			if err := applyAsymNFTScript(script); err != nil {
				_ = c.Close()
				return nil, fmt.Errorf("asym-l3: apply nftables rule: %w", err)
			}
		}
	}

	go c.rxLoop()
	return c, nil
}

func (c *AsymPacketConn) SetUplinkHook(fn UplinkHook) {
	c.txMu.Lock()
	c.uplinkHook = fn
	c.txMu.Unlock()
}

func (c *AsymPacketConn) InjectFrame(frame []byte) {
	c.handleEncryptedFrame(frame)
}

func (c *AsymPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		var timer *time.Timer
		var timeoutCh <-chan time.Time
		if dl := c.readDL.Load(); dl > 0 {
			rem := time.Until(time.Unix(0, dl))
			if rem <= 0 {
				return 0, nil, &asymTimeoutError{}
			}
			timer = time.NewTimer(rem)
			timeoutCh = timer.C
		}

		select {
		case <-c.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-c.readDLCh:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timeoutCh:
			return 0, nil, &asymTimeoutError{}
		case pkt := <-c.rxCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, pkt)
			return n, c.logicalPeer, nil
		}
	}
}

func (c *AsymPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	if len(p) > asymMaxPayload {
		return 0, fmt.Errorf("asym-l3: payload %d exceeds max %d", len(p), asymMaxPayload)
	}

	c.txMu.Lock()
	defer c.txMu.Unlock()

	var groupID uint32
	var idx, k byte
	var parityData []byte
	var parityGroup uint32
	var parityK byte

	if c.fecEnc != nil {
		groupID, idx, k, parityData, parityGroup, parityK = c.fecEnc.Add(p)
	}

	if err := c.sendPlainLocked(asymFrameData, groupID, idx, k, p); err != nil {
		return 0, err
	}
	if len(parityData) > 0 {
		_ = c.sendPlainLocked(asymFrameParity, parityGroup, parityK, parityK, parityData)
	}
	return len(p), nil
}

func (c *AsymPacketConn) sendPlainLocked(ftype byte, groupID uint32, idx, k byte, payload []byte) error {
	c.txSeq++
	seq := c.txSeq

	maxPad := c.cfg.WireMTU - (60 + asymWireHdr + 16 + asymPlainHdr + len(payload))
	padLen := 0
	if maxPad > 0 {
		if maxPad > 24 {
			maxPad = 24
		}
		var rb [1]byte
		_, _ = rand.Read(rb[:])
		padLen = int(rb[0]) % (maxPad + 1)
	}

	plain := make([]byte, asymPlainHdr+len(payload)+padLen)
	plain[0] = ftype
	binary.BigEndian.PutUint32(plain[1:5], groupID)
	plain[5] = idx
	plain[6] = k
	binary.BigEndian.PutUint16(plain[7:9], uint16(len(payload)))
	copy(plain[9:], payload)
	if padLen > 0 {
		_, _ = rand.Read(plain[9+len(payload):])
	}

	epoch := uint32(time.Now().Unix() / 300)
	frame := make([]byte, asymWireHdr, asymWireHdr+len(plain)+16)
	binary.BigEndian.PutUint32(frame[4:8], c.bootID)
	binary.BigEndian.PutUint64(frame[8:16], c.dirBit|(seq&0x7FFFFFFFFFFFFFFF))
	tag := computeAsymFastTag(c.tagKey, epoch, frame[4:16])
	copy(frame[0:4], tag[:])
	// 12-byte GCM nonce = [4B bootID][8B dirBit|seq] -> unique across restarts
	frame = c.aead.Seal(frame, frame[4:16], plain, frame[0:16])

	if c.uplinkHook != nil {
		return c.uplinkHook(frame)
	}

	src4 := c.pickSrcIPv4Locked()
	var dst4 [4]byte
	copy(dst4[:], c.peerIP)

	wirePkt := c.wrapCarrier(src4, dst4, uint32(seq), epoch, frame)
	return unix.Sendto(c.txFD, wirePkt, 0, &unix.SockaddrInet4{Addr: dst4})
}

func (c *AsymPacketConn) pickSrcIPv4Locked() [4]byte {
	if len(c.spoof4) == 0 {
		var a [4]byte
		copy(a[:], c.localIP)
		return a
	}
	idx := (c.spoofIdx / uint64(c.cfg.SpoofRotatePkts)) % uint64(len(c.spoof4))
	c.spoofIdx++
	return c.spoof4[idx]
}

func (c *AsymPacketConn) rxLoop() {
	buf := make([]byte, 4096)
	for {
		select {
		case <-c.done:
			return
		default:
		}

		n, from, err := unix.Recvfrom(c.rxFD, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
				continue
			}
			select {
			case <-c.done:
				return
			default:
				continue
			}
		}
		if sll, ok := from.(*unix.SockaddrLinklayer); ok && sll.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		frame := c.unwrapCarrier(buf[:n])
		if frame != nil {
			c.handleEncryptedFrame(frame)
		}
	}
}

func (c *AsymPacketConn) handleEncryptedFrame(frame []byte) {
	if len(frame) < asymWireHdr+asymPlainHdr+16 {
		return
	}
	wireTag := frame[0:4]
	bootID := binary.BigEndian.Uint32(frame[4:8])
	nonce8 := frame[8:16]

	val := binary.BigEndian.Uint64(nonce8)
	if (val & (1 << 63)) != c.rxDirBit {
		return
	}
	seq := val & 0x7FFFFFFFFFFFFFFF

	nowEpoch := uint32(time.Now().Unix() / 300)
	matched := false
	for _, ep := range [3]uint32{nowEpoch, nowEpoch - 1, nowEpoch + 1} {
		t := computeAsymFastTag(c.tagKey, ep, frame[4:16])
		if t[0] == wireTag[0] && t[1] == wireTag[1] && t[2] == wireTag[2] && t[3] == wireTag[3] {
			matched = true
			break
		}
	}
	if !matched {
		return
	}

	plain, err := c.aead.Open(nil, frame[4:16], frame[16:], frame[0:16])
	if err != nil || len(plain) < asymPlainHdr {
		return
	}

	c.rxMu.Lock()
	if c.rxBootID == 0 || bootID > c.rxBootID {
		c.rxBootID = bootID
		c.replay = replayWindow64{}
		c.fecDec = newInterleavedFECDecoder(128)
	} else if bootID < c.rxBootID {
		c.rxMu.Unlock()
		return
	}
	if !c.replay.Accept(seq) {
		c.rxMu.Unlock()
		return
	}

	ftype := plain[0]
	groupID := binary.BigEndian.Uint32(plain[1:5])
	idx := plain[5]
	k := plain[6]
	plen := int(binary.BigEndian.Uint16(plain[7:9]))
	if 9+plen > len(plain) {
		c.rxMu.Unlock()
		return
	}
	payload := plain[9 : 9+plen]

	var out [][]byte
	if ftype == asymFrameData {
		pktCopy := make([]byte, len(payload))
		copy(pktCopy, payload)
		out = append(out, pktCopy)
		if k > 1 {
			if rec := c.fecDec.AddData(groupID, idx, k, payload); rec != nil {
				out = append(out, rec)
			}
		}
	} else if ftype == asymFrameParity && k > 1 {
		if rec := c.fecDec.AddParity(groupID, k, payload); rec != nil {
			out = append(out, rec)
		}
	}
	c.rxMu.Unlock()

	for _, pkt := range out {
		select {
		case c.rxCh <- pkt:
		default:
		}
	}
}

func (c *AsymPacketConn) Close() error {
	c.closeOne.Do(func() {
		close(c.done)
		if c.rxFD > 0 {
			_ = unix.Close(c.rxFD)
		}
		if c.txFD > 0 {
			_ = unix.Close(c.txFD)
		}
		if c.cfg.ManageNFTEnabled() {
			tbl := c.cfg.NFTTable
			if tbl == "" {
				tbl = "nexus_asym_default"
			}
			_ = exec.Command("nft", "delete", "table", "inet", tbl).Run()
		}
	})
	return nil
}

func (c *AsymPacketConn) LocalAddr() net.Addr                { return c.logicalLocal }
func (c *AsymPacketConn) SetDeadline(t time.Time) error      { return c.SetReadDeadline(t) }
func (c *AsymPacketConn) SetWriteDeadline(_ time.Time) error { return nil }
func (c *AsymPacketConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readDL.Store(0)
	} else {
		c.readDL.Store(t.UnixNano())
	}
	if c.readDLCh != nil {
		select {
		case c.readDLCh <- struct{}{}:
		default:
		}
	}
	return nil
}

// ============================================================================
// Wire Carrier Builders & Parsers (esp50, sit41, tcpack, udp53, udp123, sctp132, ah51)
// ============================================================================

func (c *AsymPacketConn) wrapCarrier(src, dst [4]byte, seq, epoch uint32, payload []byte) []byte {
	ipID := uint16(c.ipID.Add(1))
	switch c.cfg.TxCarrier {
	case "esp50":
		spi := deriveRotatingSPI(c.spiKey, epoch)
		body := make([]byte, 8+len(payload))
		binary.BigEndian.PutUint32(body[0:4], spi)
		binary.BigEndian.PutUint32(body[4:8], seq)
		copy(body[8:], payload)
		return buildIPv4(src, dst, 50, ipID, body)

	case "ah51":
		spi := deriveRotatingSPI(c.spiKey, epoch) ^ 0xA5A5A5A5
		body := make([]byte, 12+len(payload))
		body[0] = 59
		body[1] = 1
		binary.BigEndian.PutUint32(body[4:8], spi)
		binary.BigEndian.PutUint32(body[8:12], seq)
		copy(body[12:], payload)
		return buildIPv4(src, dst, 51, ipID, body)

	case "sit41":
		body := make([]byte, 40+len(payload))
		binary.BigEndian.PutUint32(body[0:4], 0x60000000)
		binary.BigEndian.PutUint16(body[4:6], uint16(len(payload)))
		body[6] = 59
		body[7] = 64
		body[8], body[9] = 0xfd, 0x10
		copy(body[20:24], src[:])
		body[24], body[25] = 0xfd, 0x10
		copy(body[36:40], dst[:])
		copy(body[40:], payload)
		return buildIPv4(src, dst, 41, ipID, body)

	case "sctp132":
		pad := (4 - (len(payload) % 4)) % 4
		chunkLen := 4 + len(payload)
		body := make([]byte, 12+chunkLen+pad)
		binary.BigEndian.PutUint16(body[0:2], 2905)
		binary.BigEndian.PutUint16(body[2:4], 2905)
		binary.BigEndian.PutUint32(body[4:8], deriveRotatingSPI(c.spiKey, epoch))
		body[12] = 0x00
		body[13] = 0x03
		binary.BigEndian.PutUint16(body[14:16], uint16(chunkLen))
		copy(body[16:], payload)
		crc := crc32.Checksum(body, sctpCRCTable)
		binary.LittleEndian.PutUint32(body[8:12], crc)
		return buildIPv4(src, dst, 132, ipID, body)

	case "udp53", "udp123":
		sport := uint16(53)
		if c.cfg.TxCarrier == "udp123" {
			sport = 123
		}
		return buildIPv4UDP(src, dst, sport, uint16(c.cfg.TxPort), ipID, payload)

	case "tcpack":
		sport := uint16(49152 + ((seq >> 7) % 14000))
		return buildIPv4TCPAck(src, dst, sport, uint16(c.cfg.TxPort), seq, ipID, payload)

	default:
		return buildIPv4UDP(src, dst, 53, uint16(c.cfg.TxPort), ipID, payload)
	}
}

func (c *AsymPacketConn) unwrapCarrier(pkt []byte) []byte {
	if len(pkt) < 20 || (pkt[0]>>4) != 4 {
		return nil
	}
	ihl := int(pkt[0]&0x0F) * 4
	totLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if ihl < 20 || totLen < ihl || totLen > len(pkt) {
		return nil
	}
	if pkt[16] != c.localIP[0] || pkt[17] != c.localIP[1] || pkt[18] != c.localIP[2] || pkt[19] != c.localIP[3] {
		return nil
	}
	proto := pkt[9]
	l4 := pkt[ihl:totLen]

	switch c.cfg.RxCarrier {
	case "esp50":
		if proto != 50 || len(l4) <= 8 {
			return nil
		}
		return l4[8:]

	case "ah51":
		if proto != 51 || len(l4) <= 12 {
			return nil
		}
		return l4[12:]

	case "sit41":
		if proto != 41 || len(l4) <= 40 {
			return nil
		}
		v6Len := int(binary.BigEndian.Uint16(l4[4:6]))
		if 40+v6Len > len(l4) {
			return nil
		}
		return l4[40 : 40+v6Len]

	case "sctp132":
		if proto != 132 || len(l4) <= 16 {
			return nil
		}
		chunkLen := int(binary.BigEndian.Uint16(l4[14:16]))
		if chunkLen <= 4 || 12+chunkLen > len(l4) {
			return nil
		}
		return l4[16 : 12+chunkLen]

	case "udp53", "udp123":
		if proto != 17 || len(l4) <= 8 {
			return nil
		}
		wantSport := uint16(53)
		if c.cfg.RxCarrier == "udp123" {
			wantSport = 123
		}
		if binary.BigEndian.Uint16(l4[0:2]) != wantSport || int(binary.BigEndian.Uint16(l4[2:4])) != c.cfg.RxPort {
			return nil
		}
		ulen := int(binary.BigEndian.Uint16(l4[4:6]))
		if ulen <= 8 || ulen > len(l4) {
			return nil
		}
		return l4[8:ulen]

	case "tcpack":
		if proto != 6 || len(l4) <= 20 {
			return nil
		}
		if int(binary.BigEndian.Uint16(l4[2:4])) != c.cfg.RxPort {
			return nil
		}
		doff := int(l4[12]>>4) * 4
		if doff < 20 || doff >= len(l4) {
			return nil
		}
		return l4[doff:]
	}
	return nil
}

func buildIPv4(src, dst [4]byte, proto byte, ipID uint16, body []byte) []byte {
	tot := 20 + len(body)
	pkt := make([]byte, tot)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(tot))
	binary.BigEndian.PutUint16(pkt[4:6], ipID)
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // DF=1
	pkt[8] = 64
	pkt[9] = proto
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], inetChecksum(pkt[:20]))
	copy(pkt[20:], body)
	return pkt
}

func buildIPv4UDP(src, dst [4]byte, sport, dport, ipID uint16, payload []byte) []byte {
	ulen := 8 + len(payload)
	udp := make([]byte, ulen)
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	binary.BigEndian.PutUint16(udp[4:6], uint16(ulen))
	copy(udp[8:], payload)
	cs := pseudoChecksum(src, dst, 17, udp)
	if cs == 0 {
		cs = 0xFFFF
	}
	binary.BigEndian.PutUint16(udp[6:8], cs)
	return buildIPv4(src, dst, 17, ipID, udp)
}

func buildIPv4TCPAck(src, dst [4]byte, sport, dport uint16, seq uint32, ipID uint16, payload []byte) []byte {
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	binary.BigEndian.PutUint32(tcp[4:8], 0x10000000+seq*1360)
	binary.BigEndian.PutUint32(tcp[8:12], 0x20000000+seq*768)
	tcp[12] = 0x50
	tcp[13] = 0x18 // PSH + ACK
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], payload)
	binary.BigEndian.PutUint16(tcp[16:18], pseudoChecksum(src, dst, 6, tcp))
	return buildIPv4(src, dst, 6, ipID, tcp)
}

func inetChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func pseudoChecksum(src, dst [4]byte, proto byte, l4 []byte) uint16 {
	var sum uint32
	sum += uint32(src[0])<<8 | uint32(src[1])
	sum += uint32(src[2])<<8 | uint32(src[3])
	sum += uint32(dst[0])<<8 | uint32(dst[1])
	sum += uint32(dst[2])<<8 | uint32(dst[3])
	sum += uint32(proto)
	sum += uint32(len(l4))
	for i := 0; i+1 < len(l4); i += 2 {
		sum += uint32(l4[i])<<8 | uint32(l4[i+1])
	}
	if len(l4)%2 == 1 {
		sum += uint32(l4[len(l4)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// ============================================================================
// Interleaved XOR FEC + 64-bit Anti-Replay/Dedup Window + Helpers
// ============================================================================

type fecStripe struct {
	groupID uint32
	idx     byte
	maxLen  int
	parity  [2 + asymMaxPayload]byte
}

type interleavedFECEncoder struct {
	k          int
	stripes    []fecStripe
	nextStripe int
	nextGroup  uint32
}

func newInterleavedFECEncoder(k, interleave int) *interleavedFECEncoder {
	e := &interleavedFECEncoder{k: k, stripes: make([]fecStripe, interleave)}
	for i := range e.stripes {
		e.nextGroup++
		e.stripes[i].groupID = e.nextGroup
	}
	return e
}

func (e *interleavedFECEncoder) Add(payload []byte) (gid uint32, idx, k byte, parity []byte, pgid uint32, pk byte) {
	st := &e.stripes[e.nextStripe]
	e.nextStripe = (e.nextStripe + 1) % len(e.stripes)

	gid = st.groupID
	idx = st.idx
	k = byte(e.k)

	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(payload)))
	st.parity[0] ^= lenBuf[0]
	st.parity[1] ^= lenBuf[1]
	for i, b := range payload {
		st.parity[2+i] ^= b
	}
	if len(payload) > st.maxLen {
		st.maxLen = len(payload)
	}
	st.idx++

	if int(st.idx) == e.k {
		parity = make([]byte, 2+st.maxLen)
		copy(parity, st.parity[:2+st.maxLen])
		pgid = st.groupID
		pk = byte(e.k)

		e.nextGroup++
		st.groupID = e.nextGroup
		st.idx = 0
		st.maxLen = 0
		clear(st.parity[:])
	}
	return
}

type fecRecvGroup struct {
	k          byte
	haveMask   uint32
	haveParity bool
	recovered  bool
	count      int
	xorBuf     [2 + asymMaxPayload]byte
}

type interleavedFECDecoder struct {
	maxGroups int
	groups    map[uint32]*fecRecvGroup
	order     []uint32
}

func newInterleavedFECDecoder(maxGroups int) *interleavedFECDecoder {
	return &interleavedFECDecoder{
		maxGroups: maxGroups,
		groups:    make(map[uint32]*fecRecvGroup, maxGroups),
	}
}

func (d *interleavedFECDecoder) getGroup(gid uint32, k byte) *fecRecvGroup {
	if g, ok := d.groups[gid]; ok {
		return g
	}
	if len(d.order) >= d.maxGroups {
		delete(d.groups, d.order[0])
		d.order = d.order[1:]
	}
	g := &fecRecvGroup{k: k}
	d.groups[gid] = g
	d.order = append(d.order, gid)
	return g
}

func (d *interleavedFECDecoder) AddData(gid uint32, idx, k byte, payload []byte) []byte {
	if idx >= k || k > 30 {
		return nil
	}
	g := d.getGroup(gid, k)
	bit := uint32(1) << idx
	if (g.haveMask & bit) != 0 {
		return nil
	}
	g.haveMask |= bit
	g.count++
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(payload)))
	g.xorBuf[0] ^= lenBuf[0]
	g.xorBuf[1] ^= lenBuf[1]
	for i, b := range payload {
		g.xorBuf[2+i] ^= b
	}
	return d.tryRecover(g)
}

func (d *interleavedFECDecoder) AddParity(gid uint32, k byte, parity []byte) []byte {
	if len(parity) < 2 || len(parity) > 2+asymMaxPayload || k > 30 {
		return nil
	}
	g := d.getGroup(gid, k)
	if g.haveParity {
		return nil
	}
	g.haveParity = true
	for i, b := range parity {
		g.xorBuf[i] ^= b
	}
	return d.tryRecover(g)
}

func (d *interleavedFECDecoder) tryRecover(g *fecRecvGroup) []byte {
	if g.recovered || !g.haveParity || g.count != int(g.k)-1 {
		return nil
	}
	g.recovered = true
	mlen := int(binary.BigEndian.Uint16(g.xorBuf[:2]))
	if mlen == 0 || mlen > asymMaxPayload {
		return nil
	}
	rec := make([]byte, mlen)
	copy(rec, g.xorBuf[2:2+mlen])
	return rec
}

type replayWindow64 struct {
	maxSeq uint64
	bitmap uint64
}

func (r *replayWindow64) Accept(seq uint64) bool {
	if seq == 0 {
		return false
	}
	if seq > r.maxSeq {
		shift := seq - r.maxSeq
		if shift >= 64 {
			r.bitmap = 1
		} else {
			r.bitmap = (r.bitmap << shift) | 1
		}
		r.maxSeq = seq
		return true
	}
	diff := r.maxSeq - seq
	if diff >= 64 {
		return false
	}
	mask := uint64(1) << diff
	if (r.bitmap & mask) != 0 {
		return false
	}
	r.bitmap |= mask
	return true
}

func computeAsymFastTag(key []byte, epoch uint32, nonce12 []byte) [4]byte {
	var ep [4]byte
	binary.BigEndian.PutUint32(ep[:], epoch)
	h := hmac.New(sha256.New, key)
	h.Write(ep[:])
	h.Write(nonce12)
	sum := h.Sum(nil)
	var out [4]byte
	copy(out[:], sum[:4])
	return out
}

func deriveRotatingSPI(key []byte, epoch uint32) uint32 {
	var ep [4]byte
	binary.BigEndian.PutUint32(ep[:], epoch)
	h := hmac.New(sha256.New, key)
	h.Write(ep[:])
	sum := h.Sum(nil)
	spi := binary.BigEndian.Uint32(sum[:4])
	if spi < 256 {
		spi += 256
	}
	return spi
}

func defaultCarrierPort(carrier string) int {
	switch carrier {
	case "tcpack":
		return 8443
	case "udp53":
		return 53530
	case "udp123":
		return 53531
	default:
		return 53530
	}
}

func detectOutboundIPv4(dst string) net.IP {
	c, err := net.Dial("udp4", net.JoinHostPort(dst, "80"))
	if err != nil {
		return nil
	}
	defer c.Close()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return ua.IP.To4()
	}
	return nil
}

func htons(v uint16) uint16 {
	return (v<<8)&0xff00 | (v>>8)&0x00ff
}

func applyAsymNFTScript(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

type asymTimeoutError struct{}

func (e *asymTimeoutError) Error() string   { return "i/o timeout" }
func (e *asymTimeoutError) Timeout() bool   { return true }
func (e *asymTimeoutError) Temporary() bool { return true }
