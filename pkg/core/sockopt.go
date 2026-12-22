package core

import (
	"log"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	// 64KB balances low loaded ping with low CPU wakeups even on 1-vCPU micro VPSs.
	DefaultTCPNotsentLowat = 65536
	DefaultUDPSockBuf      = 4 << 20
)

var lowatWarnOnce sync.Once

// SocketControl applies clean dual-stack (IPv4 + IPv6) socket tuning:
//   - TCP: IP_PMTUDISC_DO / IPV6_MTU_DISCOVER, TCP_NODELAY, and per-socket TCP_NOTSENT_LOWAT.
//   - UDP: IP_PMTUDISC_DONT / IPV6_MTU_DISCOVER (DONT) for PPPoE/Wi-Fi safety + SO_RCVBUF/SO_SNDBUF.
//   - Never marks WAN DSCP EF.
func SocketControl(isUDP bool, udpBufBytes, tcpNotsentLowat int) func(network, address string, c syscall.RawConn) error {
	if udpBufBytes <= 0 {
		udpBufBytes = DefaultUDPSockBuf
	}
	if udpBufBytes > 8<<20 {
		udpBufBytes = 8 << 20
	}
	if tcpNotsentLowat <= 0 {
		tcpNotsentLowat = DefaultTCPNotsentLowat
	}
	return func(network, address string, c syscall.RawConn) error {
		isV6 := strings.HasSuffix(network, "6") || strings.Count(address, ":") >= 2
		return c.Control(func(fd uintptr) {
			f := int(fd)
			if isUDP {
				if isV6 {
					_ = unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DONT)
				} else {
					_ = unix.SetsockoptInt(f, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DONT)
				}
				_ = unix.SetsockoptInt(f, unix.SOL_SOCKET, unix.SO_RCVBUF, udpBufBytes)
				_ = unix.SetsockoptInt(f, unix.SOL_SOCKET, unix.SO_SNDBUF, udpBufBytes)
			} else {
				if isV6 {
					_ = unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO)
				} else {
					_ = unix.SetsockoptInt(f, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
				}
				_ = unix.SetsockoptInt(f, unix.IPPROTO_TCP, unix.TCP_NODELAY, 1)
				if err := unix.SetsockoptInt(f, unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, tcpNotsentLowat); err != nil {
					lowatWarnOnce.Do(func() {
						log.Printf("[sockopt] warning: TCP_NOTSENT_LOWAT=%d unsupported on kernel: %v", tcpNotsentLowat, err)
					})
				}
			}
		})
	}
}
