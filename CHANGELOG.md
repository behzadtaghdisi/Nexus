# Changelog

## v5.2.0 — Wartime Asymmetric L3/L4 Split-Carrier + Foreign Spoof-TX + Binary Auto-Firewall

### New Wartime Transport (`asym-l3`, disabled by default — 100% additive)
- **Asymmetric Split-Carrier Engine (`pkg/transport/asym_l3_packetconn.go`, `pkg/transport/asym_l3.go`):**
  - Independent `tx_carrier` and `rx_carrier` across 7 verified wire carriers (`udp53`, `udp123`, `tcpack`, `esp50`, `sit41`, `sctp132`, `ah51`) under a strict `1360B` DF wire MTU.
  - **Foreign Spoof-TX (`spoof_ips`):** Supports 0, 1, or multiple spoofed source IPv4s with automatic per-N-packet rotation (`spoof_rotate_pkts`), while Iran Edge remains 100% non-spoofed and authenticates frames purely via `AES-256-GCM` + rotating epoch tags (zero static wire fingerprint).
  - **Interleaved XOR FEC + 64-bit Replay/Dedup Window:** Recovers burst packet loss and silently drops transit duplicates (`bootID`-scoped nonces survive restarts cleanly).
  - **Automatic Kernel Silencing (`BuildAsymL3NFTScript`):** Isolated `nftables raw prerouting` drop rules prevent kernel `TCP RST` / `ICMP Unreachable` leaks while `AF_PACKET` captures cleanly.
  - **`UplinkHook` Ready:** Exposes hook for attaching a narrow whitelisted upload relay during total L3 egress lockouts while preserving direct high-speed spoofed downloads.
- **Built-in Binary Auto-Firewall (`pkg/core/firewall.go`):**
  - `nexus-edge` automatically syncs configured TLS/QUIC/forward ports with active `ufw` or `firewalld` on startup (`auto_firewall: true` by default).
- **Interactive Management (`scripts/nexus.sh`):**
  - Added `CAP_NET_RAW` to systemd unit templates, interactive Foreign Spoof IP prompting (single or comma-separated multi-IP) in Core setup wizard, and new menu option **`[14] Wartime Asym-L3 & Foreign Spoof IP Manager`** for live edits without reinstalling.

v5.1.4 — Eliminate `go mod tidy` Hangs on Iran Servers (Active IPv4 GOPROXY Probing, Pipe Fallback & Hard Timeouts)

### Installer & Build Hardening (`scripts/nexus.sh`)
- **Active Fastest-GOPROXY Probing (`probe_fast_goproxies`, `run_go_mod_tidy_fast`):**
  - Eliminated multi-minute `go mod tidy` hangs on Iranian VPSs (e.g., Parsabr) by probing `proxy.golang.org`, `mirrors.aliyun.com/goproxy/`, `goproxy.io`, and `goproxy.cn` over IPv4 HTTP/1.1 (`4s` connect / `6s` max) and ranking HTTP `200` responders by latency.
  - Switched `GOPROXY` separator from `,` (falls back only on 404/410) to `|` (falls back on any network reset/timeout), checked `sum.golang.org` reachability independently (`GOSUMDB=off` when blocked), and wrapped each mirror attempt in `timeout 90 go mod tidy` so a stalled mirror can never freeze the installer.
- **IPv4-First `apt-get` / `curl` + 45s `git` Timeouts + Low-RAM Build Safety:**
  - Automatically passes `-o Acquire::ForceIPv4=true` to `apt-get` and `-4` to `curl` on IPv4-routed hosts, caps `git fetch`/`clone` at `45s` before falling back to OpenSSL tarball, sets `GOMAXPROCS=1 -p 1` on `<=1.2GB` micro VPSs to prevent swap thrashing, and prints `[1/4]..[4/4]` live build progress.

## v5.1.3 — Iran-Resilient Installer & Updater (Multi-Mirror Git + OpenSSL Tarball Fallback + Go >=1.24 Check)

### Installer & Build Reliability (`scripts/nexus.sh`)
- **Automatic GitHub Mirror & OpenSSL Tarball Fallback (`sync_source_code`, `download_source_tarball`):**
  - Eliminated `gnutls_handshake() failed` installation failures on Iranian datacenters (e.g., Parsabr).
  - Enforces `http.version=HTTP/1.1` with 15s low-speed timeout, automatically falls back across `ghfast.top`, `gh-proxy.com`, `ghproxy.net`, and `mirror.ghproxy.com`, and if GnuTLS still fails, transparently downloads the repository tarball over OpenSSL `curl` (`--http1.1`).
  - Clones into a temporary directory first so failed network attempts never wipe an existing `/opt/nexus-tunnel`.
- **Smart Go 1.24+ Check & Expanded Go/GOPROXY Mirrors (`install_dependencies`, `build_project`):**
  - Checks `/usr/local/go/bin` before deciding to download Go and upgrades automatically if system Go is `< 1.24`.
  - Expanded Go binary mirrors (`go.dev`, `mirrors.aliyun.com`, `golang.google.cn`, `mirrors.ustc.edu.cn`, `mirrors.tuna.tsinghua.edu.cn`) with `--http1.1` and automatic `go mod tidy` retry over `goproxy.cn` + `mirrors.aliyun.com/goproxy/` + `goproxy.io`.

## v5.1.2 — Fix Zombie Session Resurrection on Edge (Caught by Live `go test -race`)

### Root-Cause Fix
- **Closed-Session Tombstone in Edge Registries (`pkg/transport/reality_direct.go`, `xhttp_h2.go`, `quic_v2.go`):**
  - Fixed a real production race caught by `go test -race`: when a session closed on Edge, its `SessionID` was immediately deleted from `r.sessions`; if an already-in-flight replenisher connection from the old Core session finished `WrapServerTLS` a few milliseconds later with the same `SessionID`, Edge resurrected a dead zombie session and pushed it to failover (causing `write: broken pipe` on the next `OpenStream`).
  - Added a 5-minute `closedSIDs` tombstone map across `DirectEdgeRegistry`, `XHTTP2EdgeRegistry`, and `quicListener` so late connections for a closed `SessionID` are dropped cleanly without ever resurrecting a dead session.
  - Added regression test `TestDirectEdgeRegistryRejectsLateConnAfterClose` and fixed `net.Pipe` teardown in `stealth_test.go` (cuts `pkg/stealth` test time from 11s to <0.1s).

## v5.1.1 — Fix Automatic `sch_cake` Activation, Add Automatic `tbf + fq_codel` Fallback & Reboot Persistence

### Root-Cause Fix (`scripts/nexus.sh`)
- **Fixed `tc qdisc ... cake` Silent Failure (`apply_live_nic_aqm`):**
  - Removed the invalid `noecn` keyword from `tc qdisc replace ... cake` (Linux `tc-cake` does not accept `noecn`, which caused `tc` to exit with an error even when `sch_cake` existed on the host and silently fall back to unshaped `fq_codel`).
  - Added automatic `modprobe sch_cake` before applying `cake`, so the user never needs to load kernel modules manually.
  - Added automatic shaped fallback (`modprobe sch_tbf` + `tbf rate <X>mbit` + child `fq_codel target 5ms noecn`) for kernels that genuinely lack `sch_cake`.
- **Reboot Persistence & Interactive Step-Down Verification:**
  - Persists the calibrated `sch_cake` / `tbf+fq_codel` shaper across server reboots via `nexus-aqm.service` (100% removed by Revert & Complete Uninstall).
  - Upgraded option `[10] -> [3]` verification to offer 1-click automatic 15% step-down and re-verification if `Retr` stays above 1000.

## v5.1.0 — Production-Hardened Mux-Free Core (All 7 Audit P0s + P1s Fixed) & Auto CAKE Bandwidth Calibrator

### All 7 P0 Production Blockers Fixed
- **P0-1 — Fixed Nil-Map Panic on Concurrent Replenish During Drain (`pkg/transport/reality_direct.go`):**
  - `registerCoreIdleConn` now checks `s.draining.Load()` and `<-s.closed`, and `closeIdleOnly` resets `s.idleConns` to an empty map (never `nil`). Added regression test `TestDirectSessionNoPanicOnRegisterDuringDrain`.
- **P0-2 — Removed Poisoned Dummy Dial in `openCoreOutbound` (`pkg/transport/reality_direct.go`):**
  - Removed the throwaway `dialIdleConn` + immediate `Close()` that placed a dead socket on top of Edge's LIFO `idleStack`; Core control/probes now dial `LaneRoleDirectCtrl` directly.
- **P0-3 — Decoupled Health Probes from User Idle Pool (`reality_direct.go`, `xhttp_h2.go`, `engine.go`):**
  - Core probes never touch user idle pools; Edge skips stealing the last idle connection when `LiveLanes() < 2 && activeCount > 0` so burst loads never trigger self-induced DOWN transitions.
- **P0-4 — Bounded Wait on Pool Exhaustion + Burst-Adaptive Replenisher (`reality_direct.go`, `xhttp_h2.go`):**
  - `OpenStream` now waits up to `2.5s` on `idleAvailCh` for replenished sockets instead of failing immediately, paired with a 12-worker Core replenisher that automatically scales to `1.5x` pool size for 60s during bursts.
- **P0-5 — Eliminated Periodic Pool Blackouts (`reality_direct.go`, `xhttp_h2.go`):**
  - `edgeIdleMaintainer` & `edgeIdleKeeper` now probe at most `2` connections every `5s` **in parallel** with per-connection jittered `retireAt` (`base + rand(0..50%)`), keeping >90% of the pool ready at all times. Fixed `createdAt` reset bug in `xhttp_h2.go`.
- **P0-6 — Single Contiguous TLS Write per Frame (`pkg/transport/common.go`):**
  - Replaced `net.Buffers.WriteTo` (which caused 2 separate TLS records & 2x AEAD per chunk on `*utls.UConn`/`*tls.Conn`) with a pooled contiguous frame buffer (`frameWritePool`), cutting TLS record overhead in half and eliminating alternating 25-byte record fingerprints. Added regression test `TestStealthStreamConnSingleUnderlyingWritePerChunk`.
- **P0-7 — Threshold & Graceful Drain for `xhttp-h2` Lanes (`pkg/transport/xhttp_h2.go`):**
  - Replaced instant 1-timeout `evictCoreLane` with `consecFails >= 3` threshold and `drainAndClose(15s)` so active flows on H2 lanes survive transient congestion spikes cleanly.

### Key P1 Security, UDP/OpenVPN & Operations Fixes
- **Core Persistent UDP Socket Takeover & Zero FD Leak (`pkg/forwarder/forwarder.go`):**
  - New streams after failover cleanly cancel & inherit the exact same Core UDP socket/source port via generation handoff (zero leaked FDs), using pooled 2KB buffers (no 65KB per-flow alloc), `maxUDPFlowsPerIP = 256` (CGNAT-safe), and applying `150ms` head-drop TTL only AFTER stream attach so initial WG/OpenVPN handshakes are never dropped.
- **Removed 30s `halfCloseGrace` Truncation (`pkg/forwarder/forwarder.go`):**
  - Half-closed downloads now run cleanly under the full `idleTimeout` (`2h`).
- **Wall-Clock Monotonic Sync Epoch (`pkg/failover/engine.go`):**
  - `syncEpoch` now uses monotonic `UnixNano`, preventing Edge from ignoring Core syncs after a Core restart.
- **96-Bit Random Nonce + Directional HKDF Keys in `quic-v2` (`pkg/stealth/auth.go`, `pkg/transport/quic_v2.go`):**
  - Separate `c2s`/`s2c` AES-128-GCM subkeys + full 96-bit `crypto/rand` nonces + safe `1350B` max `InitialPacketSize`.
- **Auto CAKE Bandwidth Calibrator & Hop-Range Conflict Check (`scripts/nexus.sh`):**
  - Added `[10] -> [2]` (Foreign Core `iperf3` server) & `[10] -> [3]` (Iran Edge `iperf3 -J` analyzer that inspects `Retr`, calculates 90%/85%/80% automatically, prints exact Core & Edge Mbps caps, applies live, and verifies `Retr` drop!).
  - Added `port_hopping` range overlap detection in `is_port_busy()` and wired `edge.idle_rotate_min`.

## v5.0.1 — Fix Simultaneous Multi-Server Tunneling Bug & Enhance Multi-Tunnel UX

### Root-Cause Multi-Server Fix (`scripts/nexus.sh`)
- **Fixed Silent Overwrite of Tunnel #1 When Creating Tunnel #2+:**
  - Previously `setup_edge_wizard` and `setup_core_wizard` wrote the new instance name to `active_instance` and immediately called `load_instance_vars` before the new directory existed; `load_instance_vars` saw `! -d` and silently reverted `ACTIVE_INSTANCE` back to `default`, overwriting Tunnel #1 instead of creating Tunnel #2.
  - Introduced `set_instance_vars()` so wizards bind cleanly to the new instance name, write `active_instance` only after creating `config.yaml`, and restart + verify each systemd instance (`nexus-edge@<name>` / `nexus-core@<name>`) independently.
- **Range-Aware Port Conflict Detection & Ghost-Instance Cleanup:**
  - `list_instances()` now only lists valid instances with a `config.yaml` (canceled wizards leave zero ghost entries).
  - `is_port_busy()` now detects overlaps inside forward port ranges (`start-end`), and `add_forward_rule` / `setup_edge_wizard` warn and prevent accidental port collisions between simultaneous tunnels.
- **All-Tunnels Live Health View & Accurate Banner Qdisc:**
  - Added `[6] Live Status of ALL Tunnels` in `[4] Multi-Tunnel Manager` to inspect every active tunnel's health/RTT/protocol in one view, and fixed `draw_banner()` to read `tc qdisc` from the default egress NIC instead of loopback.

## v5.0.0 — Next-Gen Mux-Free Hybrid Ecosystem & Complete P0/P1 Security/Concurrency Audit Resolution

### Major Architectural Transformation (Zero `smux`!)
- **Removed `xtaci/smux` Completely:** Eliminated user-space muxing overhead, missing `CloseWrite()` 30s hangs, `MaxReceiveBuffer` HoL stalls, and double-muxing (`smux`-over-HTTP/2).
- **Transport 1 — `reality-direct` (`pkg/transport/reality_direct.go`):**
  - Pre-warmed 1-to-1 uTLS 1.3 connection pool (`10–32` idle sockets) with 0-RTT Edge claiming, SNI-exact 3-segment ClientHello fragmentation, **AnyTLS-style first-6-write dynamic padding** (defeating TLS-in-TLS classifiers), deterministic `CloseWrite()` half-close (`streamOpFIN`), and **true hitless idle-only rotation** (never touches active SSH/OpenVPN/download connections!).
- **Transport 2 — `xhttp-h2` (`pkg/transport/xhttp_h2.go`):**
  - Native multi-connection HTTP/2 reverse streaming (`3–8` independent TCP/H2 connections, `8–24` pre-opened 0-RTT streams), true per-H2-connection health probing & eviction (`ProbeLanes`), refcounted zero-leak connection cleanup, independent read/write deadlines (`rwDeadlines`), and stealthy browser `Cookie`/`Referer`/`ETag` headers.
- **Transport 3 — `quic-v2` (`pkg/transport/quic_v2.go`):**
  - Replaced SHA256-CTR + 4B MAC with stdlib **AES-128-GCM** (HKDF-derived key, 12B counter nonce, 16B auth tag, AES-NI accelerated), added virtual remote `net.Addr` so `quic-go` never drops port-hopped replies, added self-healing pool replenishment, and enabled RFC 9221 datagrams.

### Complete Resolution of All Audit P0 & P1 Findings
- **P0.1 — Mutual EKM Channel Binding (`pkg/stealth/binding.go`, `pkg/transport/common.go`):** Core now proves PSK possession bound to `(ekm, role, sid)` (`ClientProof`) BEFORE Edge responds or attaches the lane, blocking on-path ClientHello token-theft impersonation.
- **P0.2 — Fully Pseudorandom `SessionID` & HKDF Key Separation (`pkg/stealth/auth.go`, `hkdf.go`):** Masked the 4B timestamp with `HMAC(kMask, nonce)[:4]` (eliminating the constant `0x6B` leading byte), derived separate HKDF-SHA256 subkeys for every subsystem, widened clock skew to `±300s`, bounded replay cache to `100k`, and enforced PSK `>=16` chars in `config.Load`.
- **P0.3 — Per-Lane Health Probing & Metric-Aware Failover (`pkg/failover/engine.go`):** Probing checks individual lanes via `core.LaneProber`, evicting dead lanes without killing live sessions; added lock-free `NoteActivity` (`atomic.Int64`), atomic `runCtx`, rate-limited `ReportStreamError`, RTT+Jitter-aware `Candidates()`, and periodic epoch `StreamSync`.
- **P0.4 — Negative ACKs & Forwarder Hardening (`pkg/failover/protocol.go`, `pkg/forwarder/forwarder.go`):** Added `AckTargetRefused`/`Timeout`/`Busy` (`ackTimeout=10s > coreDialTimeout=7s`), fixed `edgeUDPFlow` data race with mutex-guarded state, replaced 1024-slot tail-drop UDP channel with 64-slot **Head-Drop** queue (`150ms` TTL) + pooled 2KB buffers, added per-IP UDP flow cap (`64/IP`), added **Persistent Core UDP Sockets** (`3m` TTL, preserving OpenVPN/WireGuard source port across failovers!), and raised SSH-friendly idle timeout to `2h`.
- **P0.5 — Hardened Stealth Gate & Real CAKE Bandwidth Shaping (`pkg/stealth/gate.go`, `pkg/core/sockopt.go`, `scripts/nexus.sh`):** Enlarged Gate peek buffer to `4KB` (post-quantum ML-KEM ClientHellos), added pre-gate cap (`512`) & per-IP fallback limit (`16`), added dual-stack `IP_MTU_DISCOVER`/`IPV6_MTU_DISCOVER`, and added interactive `cake bandwidth <X>mbit ... noecn` shaping in option `[10]`.
