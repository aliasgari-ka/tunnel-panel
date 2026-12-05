//go:build linux && !386

package main

import (
	"syscall"
	"unsafe"
)

// peekByte peeks at fd without blocking: recvfrom without a source address
// (syscall.Recvfrom allocates one per call). nil: a byte or the end of stream is there.
func peekByte(fd uintptr, b *[1]byte) error {
	_, _, errno := syscall.Syscall6(syscall.SYS_RECVFROM, fd, uintptr(unsafe.Pointer(&b[0])), 1,
		syscall.MSG_PEEK|syscall.MSG_DONTWAIT, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
