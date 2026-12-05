package main

import (
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
	"unsafe"

	"github.com/xtaci/smux"
)

func withMem(t *testing.T, m uint64) {
	old := memTotal
	memTotal = m
	t.Cleanup(func() { memTotal = old })
}

func TestReadMemTotal(t *testing.T) {
	p := filepath.Join(t.TempDir(), "meminfo")
	os.WriteFile(p, []byte("MemTotal:         503428 kB\nMemFree:  1 kB\n"), 0o644)
	if got := readMemTotal(p); got != 503428<<10 {
		t.Fatalf("got %d", got)
	}
	if readMemTotal(filepath.Join(t.TempDir(), "none")) != 0 {
		t.Fatal("missing file must read as unknown")
	}
}

func TestBuffersFollowMemory(t *testing.T) {
	is32 := unsafe.Sizeof(uintptr(0)) == 4
	for _, c := range []struct {
		mem      uint64
		carriers int
		want     int
	}{
		{0, 4, maxSessionBuffer},
		{8 << 30, 4, maxSessionBuffer},
		{4 << 30, 4, maxSessionBuffer},
		{1 << 30, 4, 64 << 20},
		{512 << 20, 4, 32 << 20},
		{128 << 20, 16, minSessionBuffer},
	} {
		withMem(t, c.mem)
		want := c.want
		if is32 && (c.mem == 0 || c.mem > 2<<30) {
			want = int(min(uint64(2<<30)/4/uint64(c.carriers), maxSessionBuffer))
		}
		if got := sessionBuffer(c.carriers); got != want {
			t.Errorf("%d MiB, %d carriers: %d, want %d", c.mem>>20, c.carriers, got, want)
		}
	}
	if streamBuffer(8<<20, 256<<20) != 8<<20 || streamBuffer(8<<20, 4<<20) != 2<<20 || streamBuffer(1<<10, 4<<20) != minStreamWindow {
		t.Fatal("stream window must stay within half the session buffer")
	}
	// smux must accept what a small box gets
	withMem(t, 96<<20)
	cfg := config{Transport: "wssmux", Carriers: 16, StreamWindowKB: 65536}
	if err := smux.VerifyConfig(muxConfig(cfg)); err != nil {
		t.Fatalf("small box: %v", err)
	}
}

func TestFitMemoryLimit(t *testing.T) {
	old := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(old) })
	// the panel's 1536 MiB on a 512 MB box: lowered to half the memory
	withMem(t, 512<<20)
	debug.SetMemoryLimit(1536 << 20)
	if l := fitMemoryLimit(); l != 256<<20 || debug.SetMemoryLimit(-1) != 256<<20 {
		t.Fatalf("512 MB box: %d", l)
	}
	// a ceiling well under the memory stays
	withMem(t, 8<<30)
	debug.SetMemoryLimit(1536 << 20)
	if l := fitMemoryLimit(); l != 0 || debug.SetMemoryLimit(-1) != 1536<<20 {
		t.Fatalf("8 GB box changed: %d", l)
	}
	// no ceiling asked for on a big 64-bit server: none set
	if unsafe.Sizeof(uintptr(0)) == 8 {
		debug.SetMemoryLimit(math.MaxInt64)
		if l := fitMemoryLimit(); l != 0 {
			t.Fatalf("big server got a ceiling: %d", l)
		}
	}
	// unknown memory: unchanged
	withMem(t, 0)
	if unsafe.Sizeof(uintptr(0)) == 8 {
		debug.SetMemoryLimit(1536 << 20)
		if l := fitMemoryLimit(); l != 0 {
			t.Fatalf("unknown memory changed it: %d", l)
		}
	}
	// a tiny box never goes under the floor
	withMem(t, 64<<20)
	debug.SetMemoryLimit(1536 << 20)
	if l := fitMemoryLimit(); l != minMemLimit {
		t.Fatalf("64 MB box: %d", l)
	}
}
