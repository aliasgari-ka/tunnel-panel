//go:build linux

package main

import (
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

var congestionWarn sync.Once

// Socket options of the tunnel's own TCP connections (carriers and pooled connections, both
// ends). Users' and targets' sockets keep the kernel defaults.
const (
	// keepalive: an idle pooled connection or carrier that a middlebox forgot (or a peer that
	// vanished) is found in keepIdle + keepCount*keepInterval = 30 s instead of Go's
	// 15 s + 9*15 s = 150 s.
	keepIdle     = 15 // seconds
	keepInterval = 5
	keepCount    = 3
	// userTimeoutMs: data that stays unacknowledged this long ends the connection
	// (TCP_USER_TIMEOUT), so a flow on a black-holed connection fails within a minute
	// instead of retransmitting for ~15 minutes while the user's app waits.
	userTimeoutMs = 60_000
	// notSentLowat: at most this much not-yet-sent data waits in a socket's send buffer
	// (TCP_NOTSENT_LOWAT). Without it a busy carrier queues megabytes in the kernel, and
	// every other flow and the heartbeat on that carrier wait behind them (latency and jitter
	// under load). Set only where the system did not set a lower value already.
	notSentLowat = 128 << 10

	sysTCPUserTimeout     = 0x12 // TCP_USER_TIMEOUT
	sysTCPNotSentLowat    = 0x19 // TCP_NOTSENT_LOWAT
	systemLowatUnlimit    = -1
	systemLowatUnreadable = -2
)

// systemLowat is the kernel's net.ipv4.tcp_notsent_lowat (-1: unlimited, the kernel's
// default; -2: unreadable).
var systemLowat = sync.OnceValue(func() int64 {
	b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_notsent_lowat")
	if err != nil {
		return systemLowatUnreadable
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || v < 0 || v >= 1<<31-1 {
		return systemLowatUnlimit
	}
	return v
})

// tuneFD sets the tunnel sockets' options (see the constants above). Errors are ignored: an
// option the kernel lacks keeps its default.
func tuneFD(fd int) {
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1)
	syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE, keepIdle)
	syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL, keepInterval)
	syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPCNT, keepCount)
	syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, sysTCPUserTimeout, userTimeoutMs)
	if l := systemLowat(); l < 0 || l > notSentLowat {
		syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, sysTCPNotSentLowat, notSentLowat)
	}
	syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)
}

// carrierControl sets the carriers' TCP congestion control (config.Congestion) and the tunnel
// socket options on their sockets only: the server's other traffic keeps the kernel default. A
// loss-based default (cubic) halves a carrier's window at every random loss, and one carrier
// carries many users. A failure (module missing) leaves the kernel default and is logged once.
func carrierControl(c config) func(network, address string, raw syscall.RawConn) error {
	name := c.congestion()
	return func(network, address string, raw syscall.RawConn) error {
		var err error
		if cerr := raw.Control(func(fd uintptr) {
			tuneFD(int(fd))
			if name != "" {
				err = syscall.SetsockoptString(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CONGESTION, name)
			}
		}); cerr != nil {
			return cerr
		}
		if err != nil {
			congestionWarn.Do(func() { log.Printf("congestion control %q not set (%v): kernel default kept", name, err) })
		}
		return nil
	}
}

// tuneConn sets the tunnel socket options on an accepted connection (Go's listener puts its
// own keepalive of 15 s + 9x15 s on every accepted connection).
func tuneConn(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		if raw, err := tc.SyscallConn(); err == nil {
			raw.Control(func(fd uintptr) { tuneFD(int(fd)) })
		}
	}
}
