package transport

import (
	"crypto/rand"
	"encoding/binary"
	"math/big"
	"net"
	"sync/atomic"
	"time"
)

// HelloFragConn performs SNI-aware ClientHello fragmentation on ONLY the very
// first TLS handshake record:
//   - Parses the TLS 1.3 ClientHello to locate the exact byte offset of the
//     SNI extension (type 0x0000) hostname.
//   - Splits the ClientHello cleanly into 3 realistic TCP segments right across
//     the middle of the SNI hostname (with 2-6ms jittered pacing) so stateless
//     and first-packet SNI DPI engines cannot match the hostname while avoiding
//     anomalous 15+ micro-fragment patterns.
//   - Falls back to a clean 3-chunk split if SNI offset cannot be located.
//   - Zero overhead on every subsequent write after the ClientHello.
type HelloFragConn struct {
	net.Conn
	done atomic.Bool
}

func NewHelloFragConn(c net.Conn) net.Conn {
	return &HelloFragConn{Conn: c}
}

// findSNIHostnameBounds locates [start, end) of the SNI hostname inside a raw
// TLS ClientHello record. Returns (0, 0, false) if not found.
func findSNIHostnameBounds(pkt []byte) (int, int, bool) {
	// 5B TLS record header + 4B handshake header + 2B version + 32B random + 1B sidLen = 44
	if len(pkt) < 48 || pkt[0] != 0x16 || pkt[5] != 0x01 {
		return 0, 0, false
	}
	pos := 43
	sidLen := int(pkt[pos])
	pos += 1 + sidLen
	if pos+2 > len(pkt) {
		return 0, 0, false
	}
	csLen := int(binary.BigEndian.Uint16(pkt[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(pkt) {
		return 0, 0, false
	}
	compLen := int(pkt[pos])
	pos += 1 + compLen
	if pos+2 > len(pkt) {
		return 0, 0, false
	}
	extTotal := int(binary.BigEndian.Uint16(pkt[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > len(pkt) {
		extEnd = len(pkt)
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(pkt[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(pkt[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 && extLen >= 5 {
			// Server Name List: [2B listLen][1B nameType=0][2B nameLen][hostname]
			nameLen := int(binary.BigEndian.Uint16(pkt[pos+3 : pos+5]))
			start := pos + 5
			end := start + nameLen
			if nameLen > 0 && end <= pos+extLen {
				return start, end, true
			}
		}
		pos += extLen
	}
	return 0, 0, false
}

func (f *HelloFragConn) Write(p []byte) (int, error) {
	if f.done.Load() || len(p) < 64 || p[0] != 0x16 {
		return f.Conn.Write(p)
	}
	if !f.done.CompareAndSwap(false, true) {
		return f.Conn.Write(p)
	}

	if nd, ok := f.Conn.(interface{ SetNoDelay(bool) error }); ok {
		_ = nd.SetNoDelay(true)
	}

	var cuts []int
	if sniStart, sniEnd, ok := findSNIHostnameBounds(p); ok && sniEnd-sniStart >= 4 {
		// Segment 1 cuts inside the SNI hostname (randomized within middle 50%)
		span := sniEnd - sniStart
		midSplit := sniStart + randRange(max(1, span/4), max(2, (span*3)/4))
		// Segment 2 carries remainder of SNI + 12-48B
		seg2End := min(len(p)-2, sniEnd+randRange(12, 48))
		// Segment 3 splits extensions mid-way so stateful reassemblers see jittered segments
		seg3End := min(len(p)-1, seg2End+randRange(24, 96))
		if midSplit > 0 && midSplit < seg2End && seg2End < seg3End && seg3End < len(p) {
			cuts = []int{midSplit, seg2End, seg3End, len(p)}
		} else if midSplit > 0 && midSplit < seg2End && seg2End < len(p) {
			cuts = []int{midSplit, seg2End, len(p)}
		}
	}
	if len(cuts) == 0 {
		c1 := min(len(p)-2, randRange(48, 96))
		c2 := min(len(p)-1, c1+randRange(48, 96))
		cuts = []int{c1, c2, len(p)}
	}

	prev := 0
	total := 0
	for i, end := range cuts {
		if end <= prev {
			continue
		}
		n, err := f.Conn.Write(p[prev:end])
		total += n
		if err != nil {
			return total, err
		}
		prev = end
		if i+1 < len(cuts) {
			time.Sleep(time.Duration(randRange(2, 6)) * time.Millisecond)
		}
	}
	return total, nil
}

func randRange(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxVal-minVal+1)))
	if err != nil {
		return minVal
	}
	return minVal + int(n.Int64())
}
