package sni

import (
	"net"
	"testing"
	"time"
)

func TestPoolQuarantinesPoisonedSNIAndRecovers(t *testing.T) {
	p := NewPool([]string{"bad.example.de", "good1.example.de", "good2.example.de"})
	p.ReportFailure("bad.example.de")
	p.ReportFailure("bad.example.de") // triggers quarantine

	for i := 0; i < 20; i++ {
		if got := p.Pick(); got == "bad.example.de" {
			t.Fatalf("quarantined SNI was picked on iteration %d", i)
		}
	}

	p.ReportSuccess("bad.example.de", 45*time.Millisecond)
	sawBad := false
	for i := 0; i < 10; i++ {
		if p.Pick() == "bad.example.de" {
			sawBad = true
			break
		}
	}
	if !sawBad {
		t.Fatal("rehabilitated SNI was not returned to rotation")
	}
}

func TestSinkholeIPDetection(t *testing.T) {
	if !isBlockedSinkholeIP(net.ParseIP("10.10.34.34")) {
		t.Fatal("10.10.34.34 must be detected as sinkhole IP")
	}
	if !isBlockedSinkholeIP(net.ParseIP("127.0.0.1")) {
		t.Fatal("127.0.0.1 must be detected as sinkhole IP")
	}
	if isBlockedSinkholeIP(net.ParseIP("131.188.12.211")) {
		t.Fatal("public IP falsely flagged as sinkhole")
	}
}

func TestPoolPrefersLowerRTTSNI(t *testing.T) {
	p := NewPool([]string{"slow.example.de", "fast.example.de"})
	p.ReportSuccess("slow.example.de", 180*time.Millisecond)
	p.ReportSuccess("fast.example.de", 25*time.Millisecond)

	fastCount := 0
	for i := 0; i < 10; i++ {
		if p.Pick() == "fast.example.de" {
			fastCount++
		}
	}
	if fastCount != 10 {
		t.Fatalf("expected P2C to prefer lower-RTT SNI, got %d/10", fastCount)
	}
}
