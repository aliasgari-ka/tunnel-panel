//go:build linux

package main

import (
	"log"
	"sync"
	"syscall"
)

var congestionWarn sync.Once

// carrierControl sets the carriers' TCP congestion control (config.Congestion) on their
// sockets only: the server's other traffic keeps the kernel default. A loss-based default
// (cubic) halves a carrier's window at every random loss, and one carrier carries many
// users. A failure (module missing) leaves the kernel default and is logged once.
func carrierControl(c config) func(network, address string, raw syscall.RawConn) error {
	name := c.congestion()
	if name == "" {
		return nil
	}
	return func(network, address string, raw syscall.RawConn) error {
		var err error
		if cerr := raw.Control(func(fd uintptr) {
			err = syscall.SetsockoptString(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CONGESTION, name)
		}); cerr != nil {
			return cerr
		}
		if err != nil {
			congestionWarn.Do(func() { log.Printf("congestion control %q not set (%v): kernel default kept", name, err) })
		}
		return nil
	}
}
