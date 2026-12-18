package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Role      string          `yaml:"role"`
	Instance  string          `yaml:"instance"`
	PSK       string          `yaml:"psk"`
	CacheDir  string          `yaml:"cache_dir"`
	AutoTune  *bool           `yaml:"auto_tune"`
	Dashboard DashboardConfig `yaml:"dashboard"`
	Edge      EdgeConfig      `yaml:"edge"`
	Core      CoreConfig      `yaml:"core"`
}

func (c *Config) AutoTuneEnabled() bool {
	if c.AutoTune == nil {
		return true
	}
	return *c.AutoTune
}

type DashboardConfig struct {
	Enabled   bool   `yaml:"enabled"`
	Listen    string `yaml:"listen"`
	AuthToken string `yaml:"auth_token"`
}

type PortHoppingConfig struct {
	Enabled     bool   `yaml:"enabled"`
	StartPort   int    `yaml:"start_port"`
	EndPort     int    `yaml:"end_port"`
	IntervalSec int    `yaml:"interval_sec"`
	NFTTable    string `yaml:"nft_table"`
}

type AsymL3Config struct {
	Enabled         bool     `yaml:"enabled"`
	TxCarrier       string   `yaml:"tx_carrier"`        // esp50 | sit41 | tcpack | udp53 | udp123 | sctp132 | ah51
	RxCarrier       string   `yaml:"rx_carrier"`        // independent from tx_carrier (Split-Carrier)
	TxPort          int      `yaml:"tx_port"`           // dest port for tcpack/udp53/udp123
	RxPort          int      `yaml:"rx_port"`           // listen port for tcpack/udp53/udp123
	PeerIP          string   `yaml:"peer_ip"`           // real IPv4 of remote peer
	LocalIP         string   `yaml:"local_ip"`          // optional local IPv4 override
	SpoofIPs        []string `yaml:"spoof_ips"`         // Foreign Core spoofed source IPv4 pool (0, 1, or many)
	SpoofRotatePkts int      `yaml:"spoof_rotate_pkts"` // default: 48
	WireMTU         int      `yaml:"wire_mtu"`          // default: 1360
	FECData         int      `yaml:"fec_data"`          // default: 5 (0 = disabled)
	FECInterleave   int      `yaml:"fec_interleave"`    // default: 2
	ManageNFT       *bool    `yaml:"manage_nft"`        // default: true
	NFTTable        string   `yaml:"nft_table"`         // default: nexus_asym_<instance>
}

func (a AsymL3Config) ManageNFTEnabled() bool {
	if a.ManageNFT == nil {
		return true
	}
	return *a.ManageNFT
}

type ForwardRule struct {
	Name     string `yaml:"name"`
	Protocol string `yaml:"protocol"`
	Listen   string `yaml:"listen"`
	Target   string `yaml:"target"`
}

type EdgeConfig struct {
	TLSListen           string            `yaml:"tls_listen"`
	QUICListen          string            `yaml:"quic_listen"`
	FallbackAddr        string            `yaml:"fallback_addr"`
	AllowedFallbackSNIs []string          `yaml:"allowed_fallback_snis"`
	MimicCert           *bool             `yaml:"mimic_cert"`
	AutoFirewall        *bool             `yaml:"auto_firewall"`
	CertFile            string            `yaml:"cert_file"`
	KeyFile             string            `yaml:"key_file"`
	QUICPacketSize      int               `yaml:"quic_packet_size"`
	IdleRotateMin       int               `yaml:"idle_rotate_min"`
	RelayIdleMin        int               `yaml:"relay_idle_min"`
	PreferProtocols     []string          `yaml:"prefer_protocols"`
	AsymL3              AsymL3Config      `yaml:"asym_l3"`
	PortHopping         PortHoppingConfig `yaml:"port_hopping"`
	Forwards            []ForwardRule     `yaml:"forwards"`
}

func (e EdgeConfig) MimicCertEnabled() bool {
	if e.MimicCert == nil {
		return true
	}
	return *e.MimicCert
}

func (e EdgeConfig) AutoFirewallEnabled() bool {
	if e.AutoFirewall == nil {
		return true
	}
	return *e.AutoFirewall
}

type DirectPoolConfig struct {
	PoolSize      int `yaml:"pool_size"`
	IdleRotateMin int `yaml:"idle_rotate_min"`
	Lanes         int `yaml:"lanes"`
}

func (d DirectPoolConfig) EffectivePoolSize() int {
	if d.PoolSize > 0 {
		return d.PoolSize
	}
	return d.Lanes
}

type XHTTP2Config struct {
	H2Conns     int    `yaml:"h2_conns"`
	IdleStreams int    `yaml:"idle_streams"`
	Path        string `yaml:"path"`
	Host        string `yaml:"host"`
}

type FailoverConfig struct {
	ProbeIntervalSec int `yaml:"probe_interval_sec"`
	FailThreshold    int `yaml:"fail_threshold"`
	RecoverChecks    int `yaml:"recover_checks"`
	BaseHoldSec      int `yaml:"base_hold_sec"`
	MaxHoldSec       int `yaml:"max_hold_sec"`
}

type CoreConfig struct {
	EdgeTLSAddr       string            `yaml:"edge_tls_addr"`
	EdgeQUICAddr      string            `yaml:"edge_quic_addr"`
	SNIPool           []string          `yaml:"sni_pool"`
	TLSFragment       *bool             `yaml:"tls_fragment"`
	QUICPacketSize    int               `yaml:"quic_packet_size"`
	RelayIdleMin      int               `yaml:"relay_idle_min"`
	UDPStrictSourceIP *bool             `yaml:"udp_strict_source_ip"`
	EnabledProtocols  []string          `yaml:"enabled_protocols"`
	PreferProtocols   []string          `yaml:"prefer_protocols"`
	Direct            DirectPoolConfig  `yaml:"direct"`
	Reality           DirectPoolConfig  `yaml:"reality"`
	XHTTP             XHTTP2Config      `yaml:"xhttp"`
	AsymL3            AsymL3Config      `yaml:"asym_l3"`
	PortHopping       PortHoppingConfig `yaml:"port_hopping"`
	Failover          FailoverConfig    `yaml:"failover"`
}

func (c CoreConfig) TLSFragmentEnabled() bool {
	if c.TLSFragment == nil {
		return true
	}
	return *c.TLSFragment
}

func (c CoreConfig) EffectiveDirectPoolSize() int {
	if n := c.Direct.EffectivePoolSize(); n > 0 {
		return n
	}
	return c.Reality.EffectivePoolSize()
}

func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config yaml: %w", err)
	}
	if len(cfg.PSK) < 16 {
		return nil, fmt.Errorf("psk must be at least 16 characters (128-bit minimum entropy; recommended 64 hex chars)")
	}
	if cfg.Instance == "" {
		cfg.Instance = "default"
	}
	if cfg.CacheDir == "" {
		cfg.CacheDir = "/var/lib/nexus-tunnel/cache/" + cfg.Instance
	}
	if cfg.Dashboard.Listen == "" {
		cfg.Dashboard.Listen = "127.0.0.1:9090"
	}
	return &cfg, nil
}
