package main

import (
	"context"
	"crypto/tls"
	"errors"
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
	"nexus-tunnel/pkg/stealth"
	"nexus-tunnel/pkg/transport"
)

const version = "v5.2.2"

func resolveProtocols(list []string, asymEnabled bool) []core.ProtocolType {
	defaults := []core.ProtocolType{core.ProtoReality, core.ProtoXHTTP, core.ProtoQUIC}
	if asymEnabled {
		defaults = append(defaults, core.ProtoAsymL3)
	}
	if len(list) == 0 {
		return defaults
	}
	seen := make(map[core.ProtocolType]bool)
	out := make([]core.ProtocolType, 0, len(defaults))
	for _, s := range list {
		if p, ok := core.NormalizeProtocol(s); ok && !seen[p] {
			if p == core.ProtoAsymL3 && !asymEnabled {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range defaults {
		if !seen[p] {
			out = append(out, p)
		}
	}
	return out
}

func collectEdgeFirewallSpecs(cfg *config.Config) []core.FWPortSpec {
	var specs []core.FWPortSpec
	if _, ps, err := net.SplitHostPort(cfg.Edge.TLSListen); err == nil && ps != "" {
		specs = append(specs, core.FWPortSpec{Protocol: "tcp", PortSpec: ps})
	}
	if cfg.Edge.QUICListen != "" {
		if _, ps, err := net.SplitHostPort(cfg.Edge.QUICListen); err == nil && ps != "" {
			specs = append(specs, core.FWPortSpec{Protocol: "udp", PortSpec: ps})
		}
	}
	for _, r := range cfg.Edge.Forwards {
		if _, ps, err := net.SplitHostPort(r.Listen); err == nil && ps != "" {
			specs = append(specs, core.FWPortSpec{Protocol: r.Protocol, PortSpec: ps})
		}
	}
	return specs
}

func main() {
	cfgPath := flag.String("config", "/etc/nexus-tunnel/instances/default/config.yaml", "Path to YAML config file")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("[edge] config error: %v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	var profile *autotune.Profile
	if cfg.AutoTuneEnabled() {
		p := autotune.Detect()
		profile = &p
		log.Printf("[edge:%s] Nexus %s (Mux-Free + Asym-L3 Ecosystem) | %s", cfg.Instance, version, p.Summary())
	}

	if cfg.Edge.AutoFirewallEnabled() {
		core.SyncFirewallPorts(cfg.Instance, collectEdgeFirewallSpecs(cfg))
	}

	bus := core.NewEventBus(300)
	_, evCh := bus.Subscribe()
	go func() {
		for ev := range evCh {
			if ev.Severity == "warn" || ev.Severity == "critical" {
				log.Printf("[edge:%s] [%s] [%s] %s %v", cfg.Instance, ev.Severity, ev.Type, ev.Message, ev.Data)
			}
		}
	}()

	resetMgr := core.NewResetManager(bus, cfg.CacheDir)
	if cfg.Edge.PortHopping.NFTTable != "" {
		resetMgr.SetNFTTable(cfg.Edge.PortHopping.NFTTable)
	}
	auth := stealth.NewAuthenticator([]byte(cfg.PSK))
	defer auth.Close()
	resetMgr.Register(auth)

	diskCert, err := tls.LoadX509KeyPair(cfg.Edge.CertFile, cfg.Edge.KeyFile)
	if err != nil {
		log.Fatalf("[edge:%s] load TLS cert/key: %v", cfg.Instance, err)
	}
	cert := diskCert
	if cfg.Edge.MimicCertEnabled() {
		cert = transport.MimicDestinationCert(ctx, cfg.Edge.FallbackAddr, diskCert)
	}

	var hopper *transport.PortHopper
	if cfg.Edge.PortHopping.Enabled && cfg.Edge.QUICListen != "" {
		_, portStr, _ := net.SplitHostPort(cfg.Edge.QUICListen)
		localPort := 4443
		if p, err := net.LookupPort("udp", portStr); err == nil {
			localPort = p
		}
		hopper = transport.NewPortHopper(
			auth.PortHopKey(),
			cfg.Edge.PortHopping.StartPort,
			cfg.Edge.PortHopping.EndPort,
			localPort,
			time.Duration(cfg.Edge.PortHopping.IntervalSec)*time.Second,
			bus,
		)
		if cfg.Edge.PortHopping.NFTTable != "" {
			hopper.SetNFTTable(cfg.Edge.PortHopping.NFTTable)
		}
		hopper.SetExcludedPorts(forwarder.UDPListenPorts(cfg.Edge.Forwards))
		resetMgr.Register(hopper)
		if err := hopper.ApplyEdgeNFTables(); err != nil {
			log.Printf("[edge:%s] port hopping nftables warning: %v", cfg.Instance, err)
		}
	}

	order := resolveProtocols(cfg.Edge.PreferProtocols, cfg.Edge.AsymL3.Enabled)
	var edgeFwd *forwarder.EdgeForwarder

	eng := failover.NewEngine(order, failover.Config{
		OnSessionReady: func(sess core.Session) {
			if edgeFwd != nil {
				edgeFwd.ServeSessionInbound(ctx, sess)
			}
		},
		OnSessionDown: func(proto core.ProtocolType, _ core.Session, _ string) {
			if edgeFwd != nil {
				edgeFwd.AbortUDPFlowsForProtocol(proto)
			}
		},
	}, bus)
	resetMgr.Register(eng)
	eng.StartEdge(ctx)

	fwdOpts := forwarder.Options{}
	lowat := core.DefaultTCPNotsentLowat
	if profile != nil {
		fwdOpts.UDPSockBufBytes = profile.UDPSockBufBytes
		fwdOpts.TCPNotsentLowat = profile.TCPNotsentLowat
		fwdOpts.MaxConcurrentRelays = profile.MaxConcurrentRelays
		fwdOpts.MaxUDPFlows = profile.MaxUDPFlows
		lowat = profile.TCPNotsentLowat
	}
	if cfg.Edge.RelayIdleMin > 0 {
		fwdOpts.RelayIdleTimeout = time.Duration(cfg.Edge.RelayIdleMin) * time.Minute
	}
	edgeFwd = forwarder.NewEdgeForwarder(eng, bus, fwdOpts)
	defer edgeFwd.Close()

	onNewSession := func(sess core.Session) {
		sid := sess.ID()
		log.Printf("[edge:%s] accepted reverse session %s (%x)", cfg.Instance, sess.Protocol(), sid[:4])
		eng.AttachSession(ctx, sess)
	}

	idleRot := 20 * time.Minute
	if cfg.Edge.IdleRotateMin > 0 {
		idleRot = time.Duration(cfg.Edge.IdleRotateMin) * time.Minute
	}
	directReg := transport.NewDirectEdgeRegistry(idleRot, onNewSession)
	defer directReg.CloseAll()
	xhttpReg := transport.NewXHTTP2EdgeRegistry(onNewSession)
	defer xhttpReg.CloseAll()

	gate := stealth.NewGateWithSNIFallbacks(auth, cfg.Edge.FallbackAddr, cfg.Edge.AllowedFallbackSNIs, bus, func(conn net.Conn) {
		tlsConn, role, sid, err := transport.WrapServerTLS(conn, cert, auth)
		if err != nil {
			log.Printf("[edge:%s] auth/binding rejected %s: %v", cfg.Instance, conn.RemoteAddr(), err)
			_ = conn.Close()
			return
		}
		switch role {
		case transport.LaneRoleDirect:
			directReg.AttachIdleConn(sid, tlsConn)
		case transport.LaneRoleDirectCtrl:
			directReg.AttachControlConn(sid, tlsConn)
		case transport.LaneRoleXHTTP2:
			go xhttpReg.ServeConn(sid, tlsConn)
		default:
			log.Printf("[edge:%s] unknown lane role 0x%x from %s", cfg.Instance, role, conn.RemoteAddr())
			_ = tlsConn.Close()
		}
	})

	tlsLC := net.ListenConfig{
		KeepAlive: 15 * time.Second,
		Control:   core.SocketControl(false, 0, lowat),
	}
	tlsLn, err := tlsLC.Listen(ctx, "tcp", cfg.Edge.TLSListen)
	if err != nil {
		log.Fatalf("[edge:%s] Stealth Gate listen %s: %v", cfg.Instance, cfg.Edge.TLSListen, err)
	}
	go func() {
		log.Printf("[edge:%s] Stealth Gate on %s (REALITY Dest -> %s | Order=%v)",
			cfg.Instance, cfg.Edge.TLSListen, cfg.Edge.FallbackAddr, order)
		var delay time.Duration
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				if delay == 0 {
					delay = 5 * time.Millisecond
				} else if delay < time.Second {
					delay *= 2
				}
				time.Sleep(delay)
				continue
			}
			delay = 0
			go gate.HandleConn(c)
		}
	}()

	var quicLn core.Listener
	if cfg.Edge.QUICListen != "" {
		c2sKey, s2cKey := auth.QUICAEADKeys()
		qTr := transport.NewQUICTransport(c2sKey, s2cKey, "localhost", cfg.Edge.QUICPacketSize, hopper, bus, &cert)
		if profile != nil {
			qTr.SetProfile(*profile)
		}
		if ln, err := qTr.Listen(ctx, cfg.Edge.QUICListen); err != nil {
			log.Printf("[edge:%s] QUIC listener warning: %v", cfg.Instance, err)
		} else {
			quicLn = ln
			go func() {
				log.Printf("[edge:%s] QUIC-v2 (AES-128-GCM) listener on %s", cfg.Instance, cfg.Edge.QUICListen)
				for {
					sess, err := quicLn.Accept(ctx)
					if err != nil {
						return
					}
					sid := sess.ID()
					log.Printf("[edge:%s] accepted reverse quic-v2 session (%x)", cfg.Instance, sid[:4])
					eng.AttachSession(ctx, sess)
				}
			}()
		}
	}

	var asymLn *transport.AsymL3Listener
	if cfg.Edge.AsymL3.Enabled {
		asymCfg := cfg.Edge.AsymL3
		if asymCfg.NFTTable == "" {
			asymCfg.NFTTable = "nexus_asym_" + strings.ReplaceAll(cfg.Instance, "-", "_")
		}
		if ln, err := transport.ListenAsymL3(cfg.PSK, asymCfg); err != nil {
			log.Printf("[edge:%s] Asym-L3 listener warning: %v", cfg.Instance, err)
		} else {
			asymLn = ln
			go func() {
				log.Printf("[edge:%s] Asym-L3 listener active (tx=%s rx=%s:%d peer=%s)",
					cfg.Instance, asymCfg.TxCarrier, asymCfg.RxCarrier, asymCfg.RxPort, asymCfg.PeerIP)
				for {
					sess, err := asymLn.Accept(ctx)
					if err != nil {
						return
					}
					onNewSession(sess)
				}
			}()
		}
	}

	if err := edgeFwd.StartRules(ctx, cfg.Edge.Forwards); err != nil {
		log.Printf("[edge:%s] forwarder bind error: %v", cfg.Instance, err)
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
					Role:           "edge-iran",
					Instance:       cfg.Instance,
					ActiveProtocol: eng.ActiveProtocol(),
					ActiveTCP:      edgeFwd.ActiveTCP(),
					ActiveUDP:      edgeFwd.ActiveUDP(),
					ProbesBlocked:  gate.ProbesBlocked(),
					AutoTune:       profile,
					Protocols:      eng.Statuses(),
				}
			},
		)
		go func() {
			log.Printf("[edge:%s] Dashboard on http://%s", cfg.Instance, cfg.Dashboard.Listen)
			if err := dash.Start(ctx); err != nil {
				log.Printf("[edge:%s] dashboard error: %v", cfg.Instance, err)
			}
		}()
	}

	<-ctx.Done()
	log.Printf("[edge:%s] shutting down...", cfg.Instance)
	_ = tlsLn.Close()
	if quicLn != nil {
		_ = quicLn.Close()
	}
	if asymLn != nil {
		_ = asymLn.Close()
	}
	eng.Close()
}
