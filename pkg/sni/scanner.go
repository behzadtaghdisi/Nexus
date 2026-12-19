package sni

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

// DefaultUndergroundList is a curated database of 75+ clean, low-abuse European,
// academic, research, and infrastructure HTTPS hosts that support TLS 1.3 + HTTP/2.
// Mainstream overused SNIs (cloudflare.com, google.com, jsdelivr, yahoo, microsoft)
// are intentionally excluded to avoid shared-SNI DPI throttling.
var DefaultUndergroundList = []string{
	// German / Swiss / Austrian University & ISP Mirrors (Ultra-Clean, Low-RTT to EU/DE)
	"mirror.init7.net",
	"ftp.fau.de",
	"ftp.halifax.rwth-aachen.de",
	"mirror.netcologne.de",
	"ftp.gwdg.de",
	"ftp.uni-erlangen.de",
	"ftp.uni-stuttgart.de",
	"ftp.tu-chemnitz.de",
	"ftp.uni-bayreuth.de",
	"ftp.uni-mainz.de",
	"ftp.wrz.de",
	"mirror.23m.com",
	"mirror.wtnet.de",
	"mirror.dogado.de",
	"mirror.alwyzon.net",
	"mirror.kumi.systems",
	"mirror.hetzner.com",
	"mirror.eu.oneandone.net",
	"mirror.checkdomain.de",
	"mirror.de.leaseweb.net",
	"mirror.fra10.de.leaseweb.net",
	"mirror.chaoticum.net",
	"mirror.infomaniak.com",
	"mirror.switch.ch",
	"pkg.adfinis.com",
	"mirror.easyname.at",
	"mirror.inode.at",
	"debian.ethz.ch",
	"ubuntu.ethz.ch",

	// Dutch / Nordic / Belgian / French Academic & Infrastructure Mirrors
	"ftp.nluug.nl",
	"ftp.snt.utwente.nl",
	"mirror.nl.leaseweb.net",
	"mirror.transip.net",
	"mirror.i3d.net",
	"mirror.serverius.net",
	"ftp.acc.umu.se",
	"ftp.lysator.liu.se",
	"mirror.bahnhof.net",
	"ftp.belnet.be",
	"mirror.ox.ac.uk",
	"mirror.bytemark.co.uk",
	"mirror.vorboss.net",
	"mirror.ibcp.fr",
	"ftp.lip6.fr",
	"mirrors.ircam.fr",
	"mirror.plusserver.com",
	"mirror.dkm.cz",
	"ftp.icm.edu.pl",
	"ftp.task.gda.pl",
	"mirror.datacenter.by",
	"ftp.heanet.ie",
	"mirror.yandex.ru",

	// Clean Open-Source / Developer / Infrastructure Endpoints (TLS 1.3 + H2)
	"cdn.kernel.org",
	"www.kernel.org",
	"deb.debian.org",
	"www.debian.org",
	"dl.fedoraproject.org",
	"repo.almalinux.org",
	"download.rockylinux.org",
	"download.opensuse.org",
	"www.opensuse.org",
	"www.archlinux.org",
	"www.freebsd.org",
	"www.postgresql.org",
	"apt.postgresql.org",
	"download.qt.io",
	"cdn.kde.org",
	"ftp.gnu.org",
	"download.eclipse.org",
	"download.blender.org",
	"download.videolan.org",
	"dl.flathub.org",
	"updates.jenkins.io",
	"pkg.go.dev",
	"www.hetzner.com",
	"www.netcup.com",
	"www.ovhcloud.com",
	"www.scaleway.com",
}

// ProbeResult holds the complete 6-factor anti-DPI evaluation of a candidate SNI.
type ProbeResult struct {
	Host           string  `json:"host"`
	IP             string  `json:"ip,omitempty"`
	OK             bool    `json:"ok"`
	Score          float64 `json:"score"`
	TLS13          bool    `json:"tls13"`
	H2             bool    `json:"h2"`
	HTTPStatus     int     `json:"http_status"`
	RTTMs          float64 `json:"rtt_ms"`
	JitterMs       float64 `json:"jitter_ms"`
	CertChainBytes int     `json:"cert_chain_bytes"`
	CertCount      int     `json:"cert_count"`
	Issuer         string  `json:"issuer"`
	Err            string  `json:"err,omitempty"`
}

// isBlockedSinkholeIP detects known Iranian ISP DNS sinkhole / block-page IPs
// (e.g., 10.10.34.34-36, RFC1918 private, loopback) returned for censored domains.
func isBlockedSinkholeIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
		return true
	}
	return false
}

// ProbeHost performs a deep 6-factor anti-DPI check on a single hostname:
//  1. DNS resolution check (rejects sinkhole/private IPs like 10.10.34.34)
//  2. TLS 1.3 handshake + trusted CA chain verification + exact cert-chain size
//  3. HTTP/2 ALPN negotiation check
//  4. Live HTTP/2 HEAD request (rejects ISP redirect/block pages & broken hosts)
//  5. 2 additional fast handshake probes to measure real RTT & Jitter stability
//  6. Composite 0-100 Stealth Quality Score
func ProbeHost(ctx context.Context, host string, timeout time.Duration) ProbeResult {
	res := ProbeResult{Host: host}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	rCtx, cancel := context.WithTimeout(ctx, timeout)
	ips, err := net.DefaultResolver.LookupIP(rCtx, "ip4", host)
	cancel()
	if err != nil || len(ips) == 0 {
		res.Err = "dns_fail"
		return res
	}
	targetIP := ips[0]
	if isBlockedSinkholeIP(targetIP) {
		res.Err = "sinkhole_ip"
		return res
	}
	res.IP = targetIP.String()
	addr := net.JoinHostPort(res.IP, "443")

	// Probe 1: Full TLS 1.3 + H2 + Certificate chain + HTTP/2 HEAD verification
	t0 := time.Now()
	d := &net.Dialer{Timeout: timeout}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		res.Err = "tcp_fail"
		return res
	}
	_ = raw.SetDeadline(time.Now().Add(timeout))
	tlsConn := tls.Client(raw, &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		res.Err = "tls13_fail"
		return res
	}
	rtt1 := float64(time.Since(t0).Microseconds()) / 1000.0
	st := tlsConn.ConnectionState()
	res.TLS13 = st.Version == tls.VersionTLS13
	res.H2 = st.NegotiatedProtocol == "h2"
	res.CertCount = len(st.PeerCertificates)
	for _, cert := range st.PeerCertificates {
		res.CertChainBytes += len(cert.Raw)
	}
	if len(st.PeerCertificates) > 0 {
		res.Issuer = st.PeerCertificates[0].Issuer.CommonName
		if len(res.Issuer) > 22 {
			res.Issuer = res.Issuer[:22]
		}
	}

	if !res.TLS13 || !res.H2 || res.CertCount == 0 {
		_ = tlsConn.Close()
		res.Err = "no_tls13_h2"
		return res
	}

	// Verify real HTTP/2 HEAD responsiveness (detects ISP captive/reset intercepts)
	h2Tr := &http2.Transport{}
	if h2c, err := h2Tr.NewClientConn(tlsConn); err == nil {
		hCtx, hCancel := context.WithTimeout(ctx, timeout)
		req, _ := http.NewRequestWithContext(hCtx, http.MethodHead, "https://"+host+"/", nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36")
		resp, rerr := h2c.RoundTrip(req)
		hCancel()
		if rerr == nil && resp != nil {
			res.HTTPStatus = resp.StatusCode
			_ = resp.Body.Close()
		}
		_ = h2c.Close()
	}
	_ = tlsConn.Close()

	if res.HTTPStatus == 0 || res.HTTPStatus >= 500 || res.HTTPStatus == 451 {
		res.Err = fmt.Sprintf("bad_http_%d", res.HTTPStatus)
		return res
	}

	// Probes 2 & 3: measure true RTT & jitter stability
	rtts := []float64{rtt1}
	for i := 0; i < 2; i++ {
		if ctx.Err() != nil {
			break
		}
		pStart := time.Now()
		c2, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			res.Err = "unstable_tcp"
			return res
		}
		_ = c2.SetDeadline(time.Now().Add(timeout))
		tc2 := tls.Client(c2, &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"h2"},
		})
		if err := tc2.HandshakeContext(ctx); err != nil {
			_ = c2.Close()
			res.Err = "unstable_tls"
			return res
		}
		rtts = append(rtts, float64(time.Since(pStart).Microseconds())/1000.0)
		_ = tc2.Close()
	}

	var sum, jitSum float64
	for i, v := range rtts {
		sum += v
		if i > 0 {
			jitSum += math.Abs(v - rtts[i-1])
		}
	}
	res.RTTMs = math.Round((sum/float64(len(rtts)))*10) / 10
	if len(rtts) > 1 {
		res.JitterMs = math.Round((jitSum/float64(len(rtts)-1))*100) / 100
	}

	// Calculate composite 0..100 Anti-DPI Quality Score
	score := 100.0
	score -= math.Min(45.0, res.RTTMs*0.18)
	score -= math.Min(25.0, res.JitterMs*0.8)
	if res.HTTPStatus >= 200 && res.HTTPStatus < 300 {
		score += 5.0
	} else if res.HTTPStatus >= 400 {
		score -= 8.0
	}
	if res.CertCount >= 2 {
		score += 3.0 // Multi-cert chain mimics realistic production TLS flights best
	}
	res.Score = math.Max(0, math.Min(100, math.Round(score*10)/10))
	res.OK = true
	return res
}

// ScanHosts probes a slice of hostnames concurrently and returns passing results
// sorted by highest Anti-DPI Quality Score (tie-break: lowest RTT).
func ScanHosts(ctx context.Context, hosts []string, timeout time.Duration, workers int) []ProbeResult {
	if workers <= 0 {
		workers = 12
	}
	seen := make(map[string]bool, len(hosts))
	unique := make([]string, 0, len(hosts))
	for _, h := range hosts {
		h = strings.TrimSpace(strings.ToLower(h))
		if h != "" && !seen[h] {
			seen[h] = true
			unique = append(unique, h)
		}
	}

	jobs := make(chan string, len(unique))
	outCh := make(chan ProbeResult, len(unique))
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range jobs {
				outCh <- ProbeHost(ctx, h, timeout)
			}
		}()
	}
	for _, h := range unique {
		jobs <- h
	}
	close(jobs)
	wg.Wait()
	close(outCh)

	var winners []ProbeResult
	for r := range outCh {
		if r.OK {
			winners = append(winners, r)
		}
	}
	sort.Slice(winners, func(i, j int) bool {
		if winners[i].Score != winners[j].Score {
			return winners[i].Score > winners[j].Score
		}
		return winners[i].RTTMs < winners[j].RTTMs
	})
	return winners
}

// ScanSubnet discovers ultra-private, zero-abuse TLS 1.3 + HTTP/2 domains hosted
// on neighboring IPs in the same datacenter CIDR (e.g. "x.x.x.0/24"), similar to
// RealiTLScanner — producing SNIs with minimal RTT and zero public abuse!
func ScanSubnet(ctx context.Context, cidr string, timeout time.Duration, workers int) ([]ProbeResult, error) {
	if !strings.Contains(cidr, "/") {
		cidr += "/24"
	}
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR %q: %w", cidr, err)
	}
	ip4 := ipNet.IP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("IPv4 CIDR required")
	}
	ones, bits := ipNet.Mask.Size()
	if bits-ones > 10 {
		return nil, fmt.Errorf("CIDR too large (max /22 = 1024 IPs)")
	}
	start := binary.BigEndian.Uint32(ip4)
	count := uint32(1) << uint(bits-ones)
	if workers <= 0 {
		workers = 32
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	ipCh := make(chan string, 256)
	hostCh := make(chan string, 256)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := &net.Dialer{Timeout: timeout}
			for ipStr := range ipCh {
				if ctx.Err() != nil {
					return
				}
				raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ipStr, "443"))
				if err != nil {
					continue
				}
				_ = raw.SetDeadline(time.Now().Add(timeout))
				tc := tls.Client(raw, &tls.Config{
					InsecureSkipVerify: true,
					MinVersion:         tls.VersionTLS13,
					NextProtos:         []string{"h2"},
				})
				if err := tc.HandshakeContext(ctx); err != nil {
					_ = raw.Close()
					continue
				}
				st := tc.ConnectionState()
				_ = tc.Close()
				if st.Version != tls.VersionTLS13 || st.NegotiatedProtocol != "h2" || len(st.PeerCertificates) == 0 {
					continue
				}
				leaf := st.PeerCertificates[0]
				for _, dnsName := range leaf.DNSNames {
					if !strings.Contains(dnsName, "*") && strings.Contains(dnsName, ".") {
						hostCh <- dnsName
						break
					}
				}
			}
		}()
	}

	go func() {
		for offset := uint32(1); offset+1 < count; offset++ {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], start+offset)
			ipCh <- net.IP(b[:]).String()
		}
		close(ipCh)
		wg.Wait()
		close(hostCh)
	}()

	var discovered []string
	for h := range hostCh {
		discovered = append(discovered, h)
	}
	if len(discovered) == 0 {
		return nil, nil
	}
	return ScanHosts(ctx, discovered, timeout, 16), nil
}

func LoadListFromFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "https://")
		line = strings.TrimPrefix(line, "http://")
		line = strings.SplitN(line, "/", 2)[0]
		line = strings.SplitN(line, ":", 2)[0]
		if line != "" {
			out = append(out, line)
		}
	}
	return out, nil
}
