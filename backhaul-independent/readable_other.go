//go:build !linux

package main

import "net"

// readWaiter: elsewhere the relay reads at once (the buffer is held while it waits).
type readWaiter struct{}

func newReadWaiter(*net.TCPConn) *readWaiter { return &readWaiter{} }

func (*readWaiter) wait() error { return nil }
