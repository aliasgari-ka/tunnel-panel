//go:build !linux

package main

import "syscall"

// carrierControl: congestion control is set on Linux only.
func carrierControl(config) func(network, address string, raw syscall.RawConn) error { return nil }
