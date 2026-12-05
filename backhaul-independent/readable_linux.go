//go:build linux

package main

import (
	"net"
	"syscall"
	"unsafe"
)

// readWaiter blocks until a TCP connection has a byte, an end of stream or an error to read,
// without a read buffer: a relay goroutine waits here holding no 32 KB buffer, and takes one
// from chunkPool only once data came. Most of a busy tunnel's thousands of flows are idle at any
// moment (xe107-de5: ~8,000 flows, ~210 KB of memory each, much of it idle read buffers).
// One per flow: the raw connection and the poll callback are made once, not on every wait
// (three allocations per chunk on a busy flow).
type readWaiter struct {
	raw   syscall.RawConn
	woken bool
	peek  [1]byte
	check func(uintptr) bool
}

func newReadWaiter(c *net.TCPConn) *readWaiter {
	w := &readWaiter{}
	if raw, err := c.SyscallConn(); err == nil {
		w.raw = raw
		w.check = w.readable
	}
	return w
}

// wait returns once the connection is readable (or at once if it cannot tell).
func (w *readWaiter) wait() error {
	if w.raw == nil {
		return nil
	}
	w.woken = false
	return w.raw.Read(w.check)
}

// readable is the poll callback: true when a read would not block. It is called again only
// after the poller said the socket is readable: no second peek then (a system call per chunk
// on a busy flow); a rare false wake just makes the Read after it wait.
func (w *readWaiter) readable(fd uintptr) bool {
	if w.woken {
		return true
	}
	w.woken = true
	for {
		// recvfrom without a source address (syscall.Recvfrom allocates one per call)
		_, _, errno := syscall.Syscall6(syscall.SYS_RECVFROM, fd, uintptr(unsafe.Pointer(&w.peek[0])), 1,
			syscall.MSG_PEEK|syscall.MSG_DONTWAIT, 0, 0)
		if errno != syscall.EINTR {
			return errno != syscall.EAGAIN // data, EOF or an error: the Read after reports it
		}
	}
}
