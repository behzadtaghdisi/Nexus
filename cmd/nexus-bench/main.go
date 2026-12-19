package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: nexus-bench sink|run [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "sink":
		runSink(os.Args[2:])
	case "run":
		runBench(os.Args[2:])
	default:
		os.Exit(2)
	}
}

func runSink(args []string) {
	fs := flag.NewFlagSet("sink", flag.ExitOnError)
	tcpAddr := fs.String("tcp", ":9001", "TCP sink listen")
	udpAddr := fs.String("udp", ":9002", "UDP sink listen")
	_ = fs.Parse(args)

	go func() {
		ln, err := net.Listen("tcp", *tcpAddr)
		if err != nil {
			panic(err)
		}
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var m [1]byte
				if _, err := io.ReadFull(c, m[:]); err != nil {
					return
				}
				buf := make([]byte, 128<<10)
				switch m[0] {
				case 'U':
					_, _ = io.CopyBuffer(io.Discard, c, buf)
				case 'D':
					for {
						if _, err := c.Write(buf); err != nil {
							return
						}
					}
				case 'P':
					var p [8]byte
					for {
						if _, err := io.ReadFull(c, p[:]); err != nil {
							return
						}
						if _, err := c.Write(p[:]); err != nil {
							return
						}
					}
				}
			}(c)
		}
	}()

	pc, err := net.ListenPacket("udp", *udpAddr)
	if err != nil {
		panic(err)
	}
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = pc.WriteTo(buf[:n], addr)
	}
}

func measurePing(addr string, stop <-chan struct{}, maxSamples int) (avgMs, jitterMs, maxMs float64, count int) {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return 0, 0, 0, 0
	}
	defer c.Close()
	if _, err := c.Write([]byte{'P'}); err != nil {
		return 0, 0, 0, 0
	}
	var sum, prev, jSum float64
	var buf [8]byte
	tk := time.NewTicker(150 * time.Millisecond)
	defer tk.Stop()
	for {
		if maxSamples > 0 && count >= maxSamples {
			break
		}
		select {
		case <-stop:
			goto DONE
		case <-tk.C:
			binary.BigEndian.PutUint64(buf[:], uint64(count+1))
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			t0 := time.Now()
			if _, err := c.Write(buf[:]); err != nil {
				goto DONE
			}
			if _, err := io.ReadFull(c, buf[:]); err != nil {
				goto DONE
			}
			ms := float64(time.Since(t0).Microseconds()) / 1000.0
			sum += ms
			if count > 0 {
				jSum += math.Abs(ms - prev)
			}
			prev = ms
			if ms > maxMs {
				maxMs = ms
			}
			count++
		}
	}
DONE:
	if count == 0 {
		return 0, 0, 0, 0
	}
	j := 0.0
	if count > 1 {
		j = jSum / float64(count-1)
	}
	return sum / float64(count), j, maxMs, count
}

func tcpPhase(addr string, mode byte, conns int, dur time.Duration) (mbps, pAvg, pJit, pMax float64) {
	stop := make(chan struct{})
	var pWG sync.WaitGroup
	pWG.Add(1)
	go func() {
		defer pWG.Done()
		pAvg, pJit, pMax, _ = measurePing(addr, stop, 0)
	}()

	var total atomic.Int64
	dl := time.Now().Add(dur)
	var wg sync.WaitGroup
	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = c.Write([]byte{mode})
			buf := make([]byte, 128<<10)
			if mode == 'U' {
				for time.Now().Before(dl) {
					_ = c.SetWriteDeadline(time.Now().Add(4 * time.Second))
					n, err := c.Write(buf)
					total.Add(int64(n))
					if err != nil {
						return
					}
				}
			} else {
				for time.Now().Before(dl) {
					_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
					n, err := c.Read(buf)
					total.Add(int64(n))
					if err != nil {
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	close(stop)
	pWG.Wait()
	return (float64(total.Load()) * 8.0) / 1e6 / dur.Seconds(), pAvg, pJit, pMax
}

func udpBench(uaddr string, pktSize, pps int, dur time.Duration) {
	c, err := net.DialTimeout("udp", uaddr, 5*time.Second)
	if err != nil {
		fmt.Printf("  UDP bench error: %v\n", err)
		return
	}
	defer c.Close()

	var sent, recv atomic.Int64
	var rttSumUs, jitSumUs, prevRttUs atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		b := make([]byte, 65535)
		for {
			_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			n, err := c.Read(b)
			if err != nil {
				select {
				case <-stop:
					return
				default:
					continue
				}
			}
			if n < 8 {
				continue
			}
			ts := int64(binary.BigEndian.Uint64(b[:8]))
			rttUs := time.Now().UnixMicro() - ts
			if rttUs < 0 {
				rttUs = 0
			}
			rttSumUs.Add(rttUs)
			prev := prevRttUs.Swap(rttUs)
			if prev > 0 {
				d := rttUs - prev
				if d < 0 {
					d = -d
				}
				jitSumUs.Add(d)
			}
			recv.Add(1)
		}
	}()

	p := make([]byte, pktSize)
	tk := time.NewTicker(time.Second / time.Duration(pps))
	dl := time.Now().Add(dur)
	for time.Now().Before(dl) {
		<-tk.C
		binary.BigEndian.PutUint64(p[:8], uint64(time.Now().UnixMicro()))
		if _, err := c.Write(p); err == nil {
			sent.Add(1)
		}
	}
	tk.Stop()
	time.Sleep(400 * time.Millisecond)
	close(stop)
	wg.Wait()

	s, r := sent.Load(), recv.Load()
	loss := 100.0 * (1.0 - float64(r)/float64(max(s, 1)))
	mbps := (float64(r*int64(pktSize)) * 8.0) / 1e6 / dur.Seconds()
	avgMs := float64(rttSumUs.Load()) / float64(max(r, 1)) / 1000.0
	jitMs := float64(jitSumUs.Load()) / float64(max(r-1, 1)) / 1000.0
	fmt.Printf("  UDP (%dB @ %dpps): %.1f Mbit/s | RTT=%.1f ms | Jitter=%.2f ms | Loss=%.2f%% (%d/%d)\n",
		pktSize, pps, mbps, avgMs, jitMs, loss, r, s)
}

func runBench(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:9001", "TCP Edge forwarded address")
	uaddr := fs.String("udp", "", "Optional UDP Edge forwarded address (e.g. EDGE:9002)")
	conns := fs.Int("conns", 6, "Parallel TCP connections")
	dur := fs.Duration("dur", 12*time.Second, "Duration per phase")
	_ = fs.Parse(args)

	fmt.Printf("== Nexus v5.2.2 Full Benchmark -> %s (%d conns, %s/phase) ==\n", *addr, *conns, *dur)
	idleAvg, idleJit, idleMax, n := measurePing(*addr, make(chan struct{}), 15)
	if n == 0 {
		fmt.Println("ERROR: cannot reach nexus-bench sink on", *addr)
		os.Exit(1)
	}
	fmt.Printf("  Idle Ping:     avg=%.1f ms | jitter=%.2f ms | max=%.1f ms\n", idleAvg, idleJit, idleMax)

	dlMbps, dlAvg, dlJit, dlMax := tcpPhase(*addr, 'D', *conns, *dur)
	fmt.Printf("  Download TCP:  %.1f Mbit/s | Loaded Ping=%.1f ms (+%.1f ms) | Jitter=%.2f ms | max=%.1f ms\n",
		dlMbps, dlAvg, math.Max(0, dlAvg-idleAvg), dlJit, dlMax)

	ulMbps, ulAvg, ulJit, ulMax := tcpPhase(*addr, 'U', *conns, *dur)
	fmt.Printf("  Upload TCP:    %.1f Mbit/s | Loaded Ping=%.1f ms (+%.1f ms) | Jitter=%.2f ms | max=%.1f ms\n",
		ulMbps, ulAvg, math.Max(0, ulAvg-idleAvg), ulJit, ulMax)

	if *uaddr != "" {
		udpBench(*uaddr, 1300, 400, *dur)
	}
	fmt.Println("RESULT: PASS")
}
