//go:build linux && !386

// (not 386: it has no SYS_GETSOCKOPT, only socketcall; the code under test is the same)

package main

import (
	"context"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
)

func congestionOf(t *testing.T, c net.Conn) string {
	t.Helper()
	raw, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var name string
	raw.Control(func(fd uintptr) {
		buf := make([]byte, 16)
		n := uint32(len(buf))
		_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_TCP, syscall.TCP_CONGESTION,
			uintptrOf(buf), uintptrOfLen(&n), 0)
		if e == 0 {
			name = strings.TrimRight(string(buf[:n]), "\x00")
		}
	})
	return name
}

// The carriers run the configured congestion control on both ends (the server's accepted
// carriers inherit it from the listener); "system" leaves the kernel default.
func TestCarrierCongestion(t *testing.T) {
	avail, _ := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control")
	if !strings.Contains(string(avail), "bbr") {
		t.Skip("bbr not available on this kernel")
	}
	def, _ := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control")
	for _, test := range []struct{ setting, want string }{{"", "bbr"}, {"system", strings.TrimSpace(string(def))}} {
		c := config{Congestion: test.setting}
		l, err := (&net.ListenConfig{Control: carrierControl(c)}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		accepted := make(chan net.Conn, 1)
		go func() { a, _ := l.Accept(); accepted <- a }()
		d := net.Dialer{Control: carrierControl(c)}
		out, err := d.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		in := <-accepted
		if got := congestionOf(t, out); got != test.want {
			t.Errorf("%q: dialed carrier runs %q, want %q", test.setting, got, test.want)
		}
		if got := congestionOf(t, in); got != test.want {
			t.Errorf("%q: accepted carrier runs %q, want %q", test.setting, got, test.want)
		}
		out.Close()
		in.Close()
		l.Close()
	}
}
