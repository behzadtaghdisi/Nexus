package transport

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"

	"nexus-tunnel/pkg/config"
	"nexus-tunnel/pkg/stealth"
)

func TestAsymL3AllCarriersAndSpoofRoundTrip(t *testing.T) {
	carriers := []string{"esp50", "sit41", "tcpack", "udp53", "udp123", "sctp132", "ah51"}
	spiKey := stealth.DeriveSubkey([]byte("0123456789abcdef0123456789abcdef"), "asym-l3-esp-spi")
	spoofSrc := [4]byte{1, 1, 1, 1}
	edgeDst := [4]byte{87, 236, 38, 210}
	payload := bytes.Repeat([]byte("NX-ASYM-L3-"), 40)

	for _, car := range carriers {
		tx := &AsymPacketConn{
			cfg:    config.AsymL3Config{TxCarrier: car, TxPort: defaultCarrierPort(car)},
			spiKey: spiKey,
		}
		rx := &AsymPacketConn{
			cfg:     config.AsymL3Config{RxCarrier: car, RxPort: defaultCarrierPort(car)},
			localIP: net.IPv4(87, 236, 38, 210).To4(),
		}
		wire := tx.wrapCarrier(spoofSrc, edgeDst, 42, 1000, payload)
		if !bytes.Equal(wire[12:16], spoofSrc[:]) {
			t.Fatalf("%s: spoofed SrcIP not written", car)
		}
		got := rx.unwrapCarrier(wire)
		if !bytes.Equal(got, payload) {
			t.Fatalf("%s: roundtrip mismatch (got=%dB want=%dB)", car, len(got), len(payload))
		}
	}
}

func TestAsymL3InterleavedFECRecoversBurstLoss(t *testing.T) {
	enc := newInterleavedFECEncoder(5, 2)
	dec := newInterleavedFECDecoder(64)

	type item struct {
		gid, pgid uint32
		idx, k    byte
		data      []byte
		parity    []byte
		pk        byte
	}
	var pkts []item
	for i := 0; i < 10; i++ {
		d := bytes.Repeat([]byte{byte('A' + i)}, 100+i*17)
		gid, idx, k, par, pgid, pk := enc.Add(d)
		pkts = append(pkts, item{gid: gid, pgid: pgid, idx: idx, k: k, data: d, parity: par, pk: pk})
	}

	// Simulate 2 consecutive lost packets (index 2 & 3 -> one in each interleave stripe)
	var recovered [][]byte
	for i, it := range pkts {
		if i != 2 && i != 3 {
			if r := dec.AddData(it.gid, it.idx, it.k, it.data); r != nil {
				recovered = append(recovered, r)
			}
		}
		if len(it.parity) > 0 {
			if r := dec.AddParity(it.pgid, it.pk, it.parity); r != nil {
				recovered = append(recovered, r)
			}
		}
	}
	if len(recovered) != 2 {
		t.Fatalf("expected 2 recovered packets across burst loss, got %d", len(recovered))
	}
	if !bytes.Equal(recovered[0], pkts[2].data) || !bytes.Equal(recovered[1], pkts[3].data) {
		t.Fatal("recovered payloads do not match lost packets")
	}
}

func TestAsymL3ReplayDedupAndNFTScript(t *testing.T) {
	var rw replayWindow64
	if !rw.Accept(1) || rw.Accept(1) {
		t.Fatal("duplicate packet seq=1 must be dropped")
	}
	if !rw.Accept(5) || !rw.Accept(3) || rw.Accept(3) {
		t.Fatal("out-of-order within window should pass once and reject duplicate")
	}

	sEdge := BuildAsymL3NFTScript("nexus_asym_default", "udp53", 53530, "")
	if !strings.Contains(sEdge, "udp sport 53 udp dport 53530 notrack drop") {
		t.Fatalf("unexpected edge nft script:\n%s", sEdge)
	}
	sCore := BuildAsymL3NFTScript("nexus_asym_default", "sit41", 0, "87.236.38.210")
	if !strings.Contains(sCore, "ip saddr 87.236.38.210 ip protocol 41 notrack drop") {
		t.Fatalf("unexpected core nft script:\n%s", sCore)
	}
}

func TestAsymPacketConnSetReadDeadlineWakesBlockedReadFrom(t *testing.T) {
	c := &AsymPacketConn{
		rxCh:     make(chan []byte, 4),
		readDLCh: make(chan struct{}, 1),
		done:     make(chan struct{}),
	}
	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		_, _, err := c.ReadFrom(buf)
		errCh <- err
	}()

	time.Sleep(25 * time.Millisecond)
	_ = c.SetReadDeadline(time.Now().Add(-time.Second))

	select {
	case err := <-errCh:
		ne, ok := err.(net.Error)
		if !ok || !ne.Timeout() {
			t.Fatalf("expected timeout error from ReadFrom after past SetReadDeadline, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("ReadFrom deadlocked after SetReadDeadline (would freeze quic.Transport.Close)")
	}
}
