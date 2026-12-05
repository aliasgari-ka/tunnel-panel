//go:build linux

package main

import (
	"context"
	"net"
	"syscall"
	"testing"
)

func sockopt(t *testing.T, c net.Conn, level, name int) int {
	t.Helper()
	raw, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var v int
	var gerr error
	raw.Control(func(fd uintptr) { v, gerr = syscall.GetsockoptInt(int(fd), level, name) })
	if gerr != nil {
		t.Fatal(gerr)
	}
	return v
}

// Both ends of a carrier get the tunnel's keepalive, user timeout and send-queue limit, not
// Go's defaults (15 s + 9 x 15 s keepalive).
func TestCarrierSocketOptions(t *testing.T) {
	c := config{Congestion: "system"}
	l, err := (&net.ListenConfig{KeepAlive: -1, Control: carrierControl(c)}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l = tunedListener{l}
	defer l.Close()
	accepted := make(chan net.Conn, 1)
	go func() { a, _ := l.Accept(); accepted <- a }()
	d := net.Dialer{KeepAlive: -1, Control: carrierControl(c)}
	out, err := d.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	in := <-accepted
	defer in.Close()
	for name, conn := range map[string]net.Conn{"dialed": out, "accepted": in} {
		for _, o := range []struct {
			what        string
			level, name int
			want        int
		}{
			{"SO_KEEPALIVE", syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1},
			{"TCP_KEEPIDLE", syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE, keepIdle},
			{"TCP_KEEPINTVL", syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL, keepInterval},
			{"TCP_KEEPCNT", syscall.IPPROTO_TCP, syscall.TCP_KEEPCNT, keepCount},
			{"TCP_USER_TIMEOUT", syscall.IPPROTO_TCP, sysTCPUserTimeout, userTimeoutMs},
			{"TCP_NODELAY", syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1},
		} {
			if got := sockopt(t, conn, o.level, o.name); got != o.want {
				t.Errorf("%s %s = %d, want %d", name, o.what, got, o.want)
			}
		}
		lowat := sockopt(t, conn, syscall.IPPROTO_TCP, sysTCPNotSentLowat)
		if sys := systemLowat(); sys >= 0 && sys <= notSentLowat {
			if lowat != 0 && lowat != int(sys) { // 0: not set on the socket, the system's applies
				t.Errorf("%s lowat %d, system %d must be kept", name, lowat, sys)
			}
		} else if lowat != notSentLowat {
			t.Errorf("%s lowat %d, want %d", name, lowat, notSentLowat)
		}
	}
}
