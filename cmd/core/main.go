package main

import (
	"context"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"nexus-tunnel/pkg/autotune"
	"nexus-tunnel/pkg/config"
	"nexus-tunnel/pkg/core"
	"nexus-tunnel/pkg/dashboard"
	"nexus-tunnel/pkg/failover"
	"nexus-tunnel/pkg/forwarder"
	"nexus-tunnel/pkg/sni"
	"nexus-tunnel/pkg/stealth"
	"nexus-tunnel/pkg/transport"
)

const version = "v5.2.2"

func resolveCoreProtocols(enabled, prefer []string, asymEnabled bool) []core.ProtocolType {
	defaults := []core.ProtocolType{core.ProtoReality, core.ProtoXHTTP}
	allowed := map[core.ProtocolType]bool{}
	if len(enabled) == 0 {
		for _, p := range defaults {
			allowed[p] = true
		}
	} else {
		for _, s := range enabled {
			if p, ok := core.NormalizeProtocol(s); ok {
				allowed[p] = true
			}
		}
	}
	if asymEnabled {
		allowed[core.ProtoAsymL3] = true
	} else {
		delete(allowed, core.ProtoAsymL3)
	}

	orderSrc := prefer
	if len(orderSrc) == 0 {
		orderSrc = []string{string(core.ProtoReality), string(core.ProtoXHTTP), string(core.ProtoQUIC), string(core.ProtoAsymL3)}
	}
	seen := map[core.ProtocolType]bool{}
	out := make([]core.ProtocolType, 0, 4)
	for _, s := range orderSrc {
		if p, ok := core.NormalizeProtocol(s); ok && allowed[p] && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range core.AllProtocols {
		if allowed[p] && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func pickInt(explicit, auto int) int {
	if explicit > 0 {
		return explicit
	}
	return auto
}

func main() {
	cfgPath := flag.String("config", "/etc/nexus-tunnel/instances/default/config.yaml", "Path to YAML config file")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("[core] config error: %v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	var profile *autotune.Profile
	if cfg.AutoTuneEnabled() {
		p := autotune.Detect()
		profile = &p
		log.Printf("[core:%s] Nexus %s (Mux-Free + Asym-L3 Ecosystem) | %s", cfg.Instance, version, p.Summary())
	}

	bus := core.NewEventBus(300)
	_, evCh := bus.Subscribe()
	go func() {
		for ev := range evCh {
			log.Printf("[core:%s] [%s] [%s] %s %v", cfg.Instance, ev.Severity, ev.Type, ev.Message, ev.Data)
		}
	}()

	resetMgr := core.NewResetManager(bus, cfg.CacheDir)
	auth := stealth.NewAuthenticator([]byte(cfg.PSK))
	defer auth.Close()
	resetMgr.Register(auth)

	var hopper *transport.PortHopper
	if cfg.Core.PortHopping.Enabled {
		hopper = transport.NewPortHopper(
			auth.PortHopKey(),
			cfg.Core.PortHopping.StartPort,
			cfg.Core.PortHopping.EndPort,
			0,
			time.Duration(cfg.Core.PortHopping.IntervalSec)*time.Second,
			bus,
		)
		resetMgr.Register(hopper)
	}

	adaptiveSNI := sni.NewPool(cfg.Core.SNIPool)
	primarySNI := adaptiveSNI.Pick()

	directPool := cfg.Core.EffectiveDirectPoolSize()
	h2Conns := cfg.Core.XHTTP.H2Conns
	h2Idle := cfg.Core.XHTTP.IdleStreams
	lowat := core.DefaultTCPNotsentLowat
	udpBuf := core.DefaultUDPSockBuf
	maxRelays := 4096
	maxUDP := 8192

	if profile != nil {
		directPool = pickInt(directPool, profile.DirectPoolSize)
		h2Conns = pickInt(h2Conns, profile.H2Conns)
		h2Idle = pickInt(h2Idle, profile.H2IdleStreams)
		lowat = profile.TCPNotsentLowat
		udpBuf = profile.UDPSockBufBytes
		maxRelays = profile.MaxConcurrentRelays
		maxUDP = profile.MaxUDPFlows
	}

	idleRotate := 20 * time.Minute
	if cfg.Core.Direct.IdleRotateMin > 0 {
		idleRotate = time.Duration(cfg.Core.Direct.IdleRotateMin) * time.Minute
	}
	fragOn := cfg.Core.TLSFragmentEnabled()

	c2sKey, s2cKey := auth.QUICAEADKeys()
	qTr := transport.NewQUICTransport(c2sKey, s2cKey, primarySNI, cfg.Core.QUICPacketSize, hopper, bus, nil)
	if profile != nil {
		qTr.SetProfile(*profile)
	}

	transports := map[core.ProtocolType]core.Transport{
		core.ProtoReality: transport.NewDirectTransport(transport.DirectConfig{
			SNIPool:         cfg.Core.SNIPool,
			AdaptiveSNI:     adaptiveSNI,
			PoolSize:        directPool,
			IdleRotateEvery: idleRotate,
			TCPNotsentLowat: lowat,
			TLSFragment:     fragOn,
			Auth:            auth,
		}),
		core.ProtoXHTTP: transport.NewXHTTP2Transport(transport.XHTTP2Config{
			SNIPool:         cfg.Core.SNIPool,
			AdaptiveSNI:     adaptiveSNI,
			Path:            cfg.Core.XHTTP.Path,
			Host:            cfg.Core.XHTTP.Host,
			H2Conns:         h2Conns,
			IdleStreams:     h2Idle,
			TCPNotsentLowat: lowat,
			TLSFragment:     fragOn,
			Auth:            auth,
		}),
		core.ProtoQUIC: qTr,
	}

	asymPeer := cfg.Core.AsymL3.PeerIP
	if cfg.Core.AsymL3.Enabled {
		asymCfg := cfg.Core.AsymL3
		if asymCfg.PeerIP == "" && cfg.Core.EdgeTLSAddr != "" {
			if h, _, err := net.SplitHostPort(cfg.Core.EdgeTLSAddr); err == nil {
				asymCfg.PeerIP = h
			}
		}
		if asymCfg.NFTTable == "" {
			asymCfg.NFTTable = "nexus_asym_" + strings.ReplaceAll(cfg.Instance, "-", "_")
		}
		asymPeer = asymCfg.PeerIP
		transports[core.ProtoAsymL3] = transport.NewAsymL3Transport(cfg.PSK, asymCfg)
		log.Printf("[core:%s] Asym-L3 enabled (tx=%s rx=%s peer=%s spoof_ips=%d)",
			cfg.Instance, asymCfg.TxCarrier, asymCfg.RxCarrier, asymPeer, len(asymCfg.SpoofIPs))
	}

	order := resolveCoreProtocols(cfg.Core.EnabledProtocols, cfg.Core.PreferProtocols, cfg.Core.AsymL3.Enabled)
	remoteAddrs := make(map[core.ProtocolType]string, len(order))
	for _, p := range order {
		switch p {
		case core.ProtoQUIC:
			remoteAddrs[p] = cfg.Core.EdgeQUICAddr
		case core.ProtoAsymL3:
			remoteAddrs[p] = asymPeer
		default:
			remoteAddrs[p] = cfg.Core.EdgeTLSAddr
		}
	}

	var coreFwd *forwarder.CoreForwarder
	eng := failover.NewEngine(order, failover.Config{
		ProbeInterval: time.Duration(cfg.Core.Failover.ProbeIntervalSec) * time.Second,
		FailThreshold: cfg.Core.Failover.FailThreshold,
		RecoverChecks: cfg.Core.Failover.RecoverChecks,
		BaseHold:      time.Duration(cfg.Core.Failover.BaseHoldSec) * time.Second,
		MaxHold:       time.Duration(cfg.Core.Failover.MaxHoldSec) * time.Second,
		RemoteAddrs:   remoteAddrs,
		OnSessionReady: func(sess core.Session) {
			if coreFwd != nil {
				coreFwd.ServeSession(ctx, sess)
			}
		},
	}, bus)
	resetMgr.Register(eng)

	fwdOpts := forwarder.Options{
		UDPSockBufBytes:     udpBuf,
		TCPNotsentLowat:     lowat,
		MaxConcurrentRelays: maxRelays,
		MaxUDPFlows:         maxUDP,
		StrictUDPSourceIP:   cfg.Core.UDPStrictSourceIP,
	}
	if cfg.Core.RelayIdleMin > 0 {
		fwdOpts.RelayIdleTimeout = time.Duration(cfg.Core.RelayIdleMin) * time.Minute
	}
	coreFwd = forwarder.NewCoreForwarder(eng, fwdOpts)

	for _, p := range order {
		if tr := transports[p]; tr != nil {
			eng.RegisterTransport(tr)
		}
	}

	if cfg.Dashboard.Enabled {
		dash := dashboard.NewServer(
			cfg.Dashboard.Listen,
			cfg.Dashboard.AuthToken,
			bus,
			resetMgr,
			func() failover.TelemetrySnapshot {
				return failover.TelemetrySnapshot{
					Timestamp:      time.Now().UTC(),
					Version:        version,
					Role:           "core-foreign",
					Instance:       cfg.Instance,
					ActiveProtocol: eng.ActiveProtocol(),
					ActiveTCP:      coreFwd.ActiveTCP(),
					ActiveUDP:      coreFwd.ActiveUDP(),
					AutoTune:       profile,
					Protocols:      eng.Statuses(),
				}
			},
		)
		go func() {
			log.Printf("[core:%s] Dashboard on http://%s", cfg.Instance, cfg.Dashboard.Listen)
			if err := dash.Start(ctx); err != nil {
				log.Printf("[core:%s] dashboard error: %v", cfg.Instance, err)
			}
		}()
	}

	log.Printf("[core:%s] dialing Edge (%s) | Protocols=%v | TLSFragment=%v | SNIs=%v",
		cfg.Instance, cfg.Core.EdgeTLSAddr, order, fragOn, cfg.Core.SNIPool)
	go eng.StartCore(ctx)

	<-ctx.Done()
	log.Printf("[core:%s] shutting down...", cfg.Instance)
	eng.Close()
}
