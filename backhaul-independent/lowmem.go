package main

import (
	"bufio"
	"log"
	"math"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"unsafe"
)

// Small servers (a 512 MB VPS, a 32-bit ARM or MIPS box): the panel's GOMEMLIMIT is at least
// 1536 MiB, more than such a box has, so the GC would never hold the core back before the
// kernel's OOM killer did; and the smux buffers were sized for 4 GB+ servers (256 MiB per
// carrier). memBudget reads the box's memory once at start and both follow it. On a server
// with 4 GB or more nothing changes.

const (
	maxSessionBuffer = 256 << 20
	minSessionBuffer = 4 << 20
	minStreamWindow  = 64 << 10
	minMemLimit      = 48 << 20
)

// memTotal is the server's memory in bytes (0 = unknown), read once at start (tests set it).
var memTotal = readMemTotal("/proc/meminfo")

func readMemTotal(path string) uint64 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) >= 2 && f[0] == "MemTotal:" {
			kb, err := strconv.ParseUint(f[1], 10, 64)
			if err != nil {
				return 0
			}
			return kb << 10
		}
	}
	return 0
}

// usableMemory: the memory the core may plan with — the server's, but on a 32-bit CPU never
// more than 2 GiB (the process's address space is ~3 GiB at best).
func usableMemory() uint64 {
	m := memTotal
	if unsafe.Sizeof(uintptr(0)) == 4 && (m == 0 || m > 2<<30) {
		m = 2 << 30
	}
	return m
}

// sessionBuffer is one carrier's smux receive buffer: all carriers together get at most a
// quarter of the memory, 4-256 MiB each.
func sessionBuffer(carriers int) int {
	m := usableMemory()
	if m == 0 {
		return maxSessionBuffer
	}
	if carriers < 1 {
		carriers = 1
	}
	per := m / 4 / uint64(carriers)
	return int(min(max(per, minSessionBuffer), maxSessionBuffer))
}

// streamBuffer is a stream's window: the configured one, but at most half its carrier's buffer
// (smux refuses a window above the session buffer).
func streamBuffer(window, session int) int {
	return max(min(window, session/2), minStreamWindow)
}

// fitMemoryLimit lowers the GC ceiling (GOMEMLIMIT) to half the memory when it is above 80 % of
// it: a limit the box can't reach is no limit. It returns the new limit (0 = unchanged).
func fitMemoryLimit() int64 {
	m := usableMemory()
	if m == 0 {
		return 0
	}
	cur := debug.SetMemoryLimit(-1)
	if cur != math.MaxInt64 && uint64(cur) <= m/10*8 {
		return 0
	}
	if cur == math.MaxInt64 && memTotal >= 4<<30 && unsafe.Sizeof(uintptr(0)) == 8 {
		return 0 // no limit asked for, and a big server: the GC's own pacing is fine
	}
	limit := max(int64(m/2), minMemLimit)
	debug.SetMemoryLimit(limit)
	return limit
}

func tuneForMemory() {
	if l := fitMemoryLimit(); l > 0 {
		log.Printf("memory: %d MiB on this server: GC ceiling set to %d MiB", memTotal>>20, l>>20)
	}
}
