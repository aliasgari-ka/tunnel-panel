//go:build !linux

package main

import (
	"net"
	"syscall"
)

// carrierControl: congestion control and the tunnel socket options are set on Linux only.
func carrierControl(config) func(network, address string, raw syscall.RawConn) error { return nil }

// tuneConn: Linux only.
func tuneConn(net.Conn) {}
