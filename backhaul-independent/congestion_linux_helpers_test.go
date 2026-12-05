//go:build linux && !386

// (not 386: it has no SYS_GETSOCKOPT, only socketcall; the code under test is the same)

package main

import "unsafe"

func uintptrOf(b []byte) uintptr     { return uintptr(unsafe.Pointer(&b[0])) }
func uintptrOfLen(n *uint32) uintptr { return uintptr(unsafe.Pointer(n)) }
