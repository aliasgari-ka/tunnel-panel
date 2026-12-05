//go:build !linux

package main

import "net"

// waitReadable: elsewhere the relay reads at once (the buffer is held while it waits).
func waitReadable(*net.TCPConn) error { return nil }
