package main

import "testing"

// A 10th WARP account would make the selector "warp1" take warp10 too (Xray matches by prefix):
// the panel never asks the agent for more than wpMax.
func TestWpMinWarpsCapped(t *testing.T) {
	for _, c := range []struct {
		carry, spare int
		used         bool
		want         int
	}{{1, 1, true, 2}, {8, 1, true, 9}, {8, 3, true, 9}, {12, 1, true, 9}, {3, 1, false, 0}} {
		if got := wpMinWarps(c.carry, c.spare, c.used); got != c.want {
			t.Errorf("wpMinWarps(%d, %d, %v) = %d, want %d", c.carry, c.spare, c.used, got, c.want)
		}
	}
}
