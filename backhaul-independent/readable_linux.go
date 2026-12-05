//go:build linux

package main

import (
	"net"
	"syscall"
)

// waitReadable blocks until c has a byte, an end of stream or an error to read, without a
// read buffer: a relay goroutine waits here holding no 32 KB buffer, and takes one from
// chunkPool only once data came. Most of a busy tunnel's thousands of flows are idle at any
// moment (xe107-de5: ~8,000 flows, ~210 KB of memory each, much of it idle read buffers).
func waitReadable(c *net.TCPConn) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var peek [1]byte
	waitErr := raw.Read(func(fd uintptr) bool {
		for {
			_, _, err := syscall.Recvfrom(int(fd), peek[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
			if err != syscall.EINTR {
				return err != syscall.EAGAIN // data, EOF or an error: the Read after reports it
			}
		}
	})
	return waitErr
}
