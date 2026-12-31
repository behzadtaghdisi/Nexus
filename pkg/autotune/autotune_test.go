package autotune

import (
	"strings"
	"testing"
)

func TestBuildProfileTiers(t *testing.T) {
	micro := BuildProfile(1, 512, 65536)
	if micro.Tier != TierMicro || micro.DirectPoolSize != 12 || micro.H2Conns != 4 || micro.TCPNotsentLowat != 65536 {
		t.Fatalf("unexpected micro profile: %+v", micro)
	}
	std := BuildProfile(2, 2048, 65536)
	if std.Tier != TierStandard || std.DirectPoolSize != 24 || std.H2Conns != 6 {
		t.Fatalf("unexpected standard profile: %+v", std)
	}
	ded := BuildProfile(16, 32768, 1048576)
	if ded.Tier != TierDedicated || ded.DirectPoolSize != 44 || ded.H2Conns != 10 {
		t.Fatalf("unexpected dedicated profile: %+v", ded)
	}
}

func TestSysctlConfigVersionAndClean(t *testing.T) {
	p := BuildProfile(2, 2048, 65536)
	cfg := p.SysctlConfig()
	if !strings.Contains(cfg, "v5.2.1") || !strings.Contains(cfg, "tcp_congestion_control=bbr") || strings.Contains(cfg, "tcp_notsent_lowat") {
		t.Fatalf("unexpected sysctl config:\n%s", cfg)
	}
}
