package autotune

import (
	"bufio"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

type Tier string

const (
	TierMicro     Tier = "micro"
	TierStandard  Tier = "standard"
	TierHighPerf  Tier = "high_perf"
	TierDedicated Tier = "dedicated"
)

type Profile struct {
	Tier        Tier   `json:"tier"`
	CPUs        int    `json:"cpus"`
	RAMMB       uint64 `json:"ram_mb"`
	NoFileLimit uint64 `json:"nofile_limit"`

	UDPSockBufBytes int `json:"udp_sock_buf_bytes"`
	TCPNotsentLowat int `json:"tcp_notsent_lowat"`

	DirectPoolSize int `json:"direct_pool_size"`

	H2Conns       int `json:"h2_conns"`
	H2IdleStreams int `json:"h2_idle_streams"`

	QUICConns         int   `json:"quic_conns"`
	QUICInitStreamWin int   `json:"quic_init_stream_win"`
	QUICMaxStreamWin  int   `json:"quic_max_stream_win"`
	QUICInitConnWin   int   `json:"quic_init_conn_win"`
	QUICMaxConnWin    int   `json:"quic_max_conn_win"`
	QUICMaxStreams    int64 `json:"quic_max_streams"`

	MaxConcurrentRelays int `json:"max_concurrent_relays"`
	MaxUDPFlows         int `json:"max_udp_flows"`
}

func Detect() Profile {
	cpus := runtime.NumCPU()
	if cpus < 1 {
		cpus = 1
	}
	return BuildProfile(cpus, readTotalRAMMB(), readNoFileLimit())
}

func BuildProfile(cpus int, ramMB, nofile uint64) Profile {
	if cpus < 1 {
		cpus = 1
	}
	if ramMB == 0 {
		ramMB = 2048
	}

	p := Profile{
		CPUs:        cpus,
		RAMMB:       ramMB,
		NoFileLimit: nofile,
	}

	switch {
	case ramMB <= 1200 || cpus <= 1:
		p.Tier = TierMicro
		p.UDPSockBufBytes = 2 << 20
		p.TCPNotsentLowat = 65536
		p.DirectPoolSize = 12
		p.H2Conns = 4
		p.H2IdleStreams = 10
		p.QUICConns = 2
		p.QUICInitStreamWin = 2 << 20
		p.QUICMaxStreamWin = 8 << 20
		p.QUICInitConnWin = 4 << 20
		p.QUICMaxConnWin = 32 << 20
		p.QUICMaxStreams = 1024
		p.MaxConcurrentRelays = 1024
		p.MaxUDPFlows = 2048

	case ramMB <= 4200 || cpus <= 4:
		p.Tier = TierStandard
		p.UDPSockBufBytes = 4 << 20
		p.TCPNotsentLowat = 65536
		p.DirectPoolSize = 24
		p.H2Conns = 6
		p.H2IdleStreams = 16
		p.QUICConns = 2
		p.QUICInitStreamWin = 2 << 20
		p.QUICMaxStreamWin = 16 << 20
		p.QUICInitConnWin = 8 << 20
		p.QUICMaxConnWin = 64 << 20
		p.QUICMaxStreams = 4096
		p.MaxConcurrentRelays = 4096
		p.MaxUDPFlows = 8192

	case ramMB <= 8500:
		p.Tier = TierHighPerf
		p.UDPSockBufBytes = 6 << 20
		p.TCPNotsentLowat = 65536
		p.DirectPoolSize = 32
		p.H2Conns = 8
		p.H2IdleStreams = 24
		p.QUICConns = 3
		p.QUICInitStreamWin = 4 << 20
		p.QUICMaxStreamWin = 24 << 20
		p.QUICInitConnWin = 12 << 20
		p.QUICMaxConnWin = 96 << 20
		p.QUICMaxStreams = 4096
		p.MaxConcurrentRelays = 8192
		p.MaxUDPFlows = 16384

	default:
		p.Tier = TierDedicated
		p.UDPSockBufBytes = 8 << 20
		p.TCPNotsentLowat = 98304
		p.DirectPoolSize = 44
		p.H2Conns = 10
		p.H2IdleStreams = 32
		p.QUICConns = 4
		p.QUICInitStreamWin = 4 << 20
		p.QUICMaxStreamWin = 32 << 20
		p.QUICInitConnWin = 16 << 20
		p.QUICMaxConnWin = 128 << 20
		p.QUICMaxStreams = 8192
		p.MaxConcurrentRelays = 16384
		p.MaxUDPFlows = 32768
	}

	if nofile > 512 {
		safe := int(nofile / 4)
		if safe < p.MaxUDPFlows {
			p.MaxUDPFlows = safe
		}
		if safe < p.MaxConcurrentRelays {
			p.MaxConcurrentRelays = safe
		}
	}
	return p
}

func (p Profile) Summary() string {
	return fmt.Sprintf("tier=%s cpu=%d ram=%dMB lowat=%dKB directPool=%d xhttpH2=%d(idle=%d) quic=%d maxRelays=%d",
		p.Tier, p.CPUs, p.RAMMB, p.TCPNotsentLowat>>10,
		p.DirectPoolSize, p.H2Conns, p.H2IdleStreams, p.QUICConns, p.MaxConcurrentRelays)
}

func (p Profile) SysctlConfig() string {
	maxBuf := 12 << 20
	if p.Tier == TierMicro {
		maxBuf = 6 << 20
	}
	return fmt.Sprintf(`# Managed by Nexus Tunnel v5.2.1 (tier=%s, ram=%dMB, cpu=%d)
net.core.default_qdisc=fq_codel
net.ipv4.tcp_congestion_control=bbr
net.core.rmem_default=524288
net.core.wmem_default=524288
net.core.rmem_max=%d
net.core.wmem_max=%d
net.core.optmem_max=65536
net.ipv4.tcp_rmem=4096 87380 %d
net.ipv4.tcp_wmem=4096 65536 %d
net.ipv4.udp_rmem_min=65536
net.ipv4.udp_wmem_min=65536
net.ipv4.tcp_window_scaling=1
net.ipv4.tcp_sack=1
net.ipv4.tcp_ecn=0
net.ipv4.tcp_mtu_probing=1
net.ipv4.tcp_base_mss=1024
net.ipv4.tcp_fastopen=1
net.ipv4.tcp_slow_start_after_idle=0
net.core.somaxconn=65535
net.core.netdev_max_backlog=16384
net.ipv4.tcp_max_syn_backlog=65535
net.ipv4.tcp_tw_reuse=1
net.ipv4.ip_local_port_range=10240 65535
net.ipv4.tcp_fin_timeout=15
net.ipv4.tcp_keepalive_time=600
net.ipv4.tcp_keepalive_intvl=30
net.ipv4.tcp_keepalive_probes=5
`, p.Tier, p.RAMMB, p.CPUs, maxBuf, maxBuf, maxBuf, maxBuf)
}

func readTotalRAMMB() uint64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 2048
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
					return kb / 1024
				}
			}
		}
	}
	return 2048
}

func readNoFileLimit() uint64 {
	var r syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &r); err != nil {
		return 65536
	}
	return r.Cur
}
