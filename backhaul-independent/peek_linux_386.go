//go:build linux && 386

package main

import "syscall"

// peekByte peeks at fd without blocking (linux/386 has recvfrom only through socketcall).
func peekByte(fd uintptr, b *[1]byte) error {
	_, _, err := syscall.Recvfrom(int(fd), b[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
	return err
}
