package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"nexus-tunnel/pkg/sni"
)

func main() {
	filePath := flag.String("file", "", "Optional file with custom SNI domains (one per line)")
	subnet := flag.String("subnet", "", "Optional IPv4 CIDR to scan neighboring datacenter IPs (e.g. 1.2.3.0/24)")
	topN := flag.Int("top", 12, "Number of best SNIs to display")
	timeoutSec := flag.Int("timeout", 3, "Per-domain timeout in seconds")
	plain := flag.Bool("plain", false, "Print only top N winning hostnames (one per line)")
	workers := flag.Int("workers", 16, "Parallel scan workers")
	flag.Parse()

	timeout := time.Duration(*timeoutSec) * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	var (
		winners []sni.ProbeResult
		err     error
		total   int
	)

	if *subnet != "" {
		if !*plain {
			fmt.Printf("Scanning datacenter subnet %s for unique TLS 1.3 + HTTP/2 SNIs (timeout=%s)...\n", *subnet, timeout)
		}
		winners, err = sni.ScanSubnet(ctx, *subnet, timeout, max(24, *workers))
		if err != nil {
			fmt.Fprintf(os.Stderr, "subnet scan error: %v\n", err)
			os.Exit(1)
		}
		total = len(winners)
	} else {
		list := sni.DefaultUndergroundList
		if *filePath != "" {
			custom, lerr := sni.LoadListFromFile(*filePath)
			if lerr != nil {
				fmt.Fprintf(os.Stderr, "error reading %s: %v\n", *filePath, lerr)
				os.Exit(1)
			}
			if len(custom) > 0 {
				list = custom
			}
		}
		total = len(list)
		if !*plain {
			fmt.Printf("Deep-scanning %d underground SNIs (DNS sinkhole + TLS 1.3 + H2 HEAD + 3-probe Jitter)...\n", total)
		}
		winners = sni.ScanHosts(ctx, list, timeout, *workers)
	}

	if len(winners) == 0 {
		if !*plain {
			fmt.Println("No clean TLS 1.3 + HTTP/2 SNIs passed from this server.")
		}
		os.Exit(1)
	}

	limit := *topN
	if limit <= 0 || limit > len(winners) {
		limit = len(winners)
	}

	if *plain {
		for i := 0; i < limit; i++ {
			fmt.Println(winners[i].Host)
		}
		return
	}

	fmt.Printf("\nPassed %d / %d clean TLS 1.3 + HTTP/2 SNIs (Top %d by Anti-DPI Score):\n", len(winners), total, limit)
	fmt.Printf("  %-3s %-28s %-6s %-8s %-8s %-5s %-7s %-22s\n",
		"#", "CLEAN SNI DOMAIN", "SCORE", "RTT(ms)", "JITTER", "HTTP", "CERT(B)", "ISSUER")
	fmt.Println("  ─────────────────────────────────────────────────────────────────────────────────────────────")
	for i := 0; i < limit; i++ {
		w := winners[i]
		fmt.Printf("  %-3d %-28s %-6.1f %-8.1f %-8.2f %-5d %-7d %-22s\n",
			i+1, w.Host, w.Score, w.RTTMs, w.JitterMs, w.HTTPStatus, w.CertChainBytes, w.Issuer)
	}
}
