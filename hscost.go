package main

import (
	"fmt"
	"runtime"
	"strings"
)

// Standby cost: every hot-standby path runs its cores all the time, also while nobody is on
// it. A core the server has to emulate (the amd64 Backhaul Premium and TP Tunnel cores under
// box64/qemu on an arm64 server, the arm64-only Premium v1 under qemu on amd64) costs several
// times its native CPU for each packet, and on a server with 2 cores that standby took a
// share the users' own path needed (usa-kharej, 2 arm64 cores, ~90 % busy, 2026-11-13).
//
// Auto mode leaves such a path out of the standby list on that route when at least
// hsCheapEnough cheaper paths worked on the route's benchmark. It never takes out a path that
// runs (the next full Start of the tunnel plans without it), nor one the user asked for by
// hand (put back after a removal, or "use" on it: HSWant); the user can still remove or
// add any path on the card.

// hsCheapEnough: cheaper paths that must have worked on the benchmark before an expensive
// one is left out (the switcher still needs somewhere to go).
const hsCheapEnough = 2

// hsSmallCores: a server with at most this many cores can't spare an emulated standby core.
const hsSmallCores = 2

func archIsARM(arch string) bool {
	a := strings.ToLower(arch)
	return strings.HasPrefix(a, "aarch64") || strings.HasPrefix(a, "arm")
}

func archIsX86(arch string) bool {
	a := strings.ToLower(arch)
	return a == "x86_64" || a == "amd64"
}

// methodEmulatedOn: m's core runs under emulation on a server of this arch.
func methodEmulatedOn(m *Method, arch string) bool {
	switch {
	case m == nil || arch == "":
		return false
	case m.HelperArch == "amd64":
		return archIsARM(arch)
	case m.ID == methodPremiumV1.ID: // the vendor's arm64 build only (v1Emulated)
		return archIsX86(arch)
	}
	return false
}

// hsCostlyOn says why m is expensive as a standby path between srv and fsrv ("" = it isn't):
// it is emulated on a server with at most hsSmallCores cores (its size as last read).
func hsCostlyOn(m *Method, srv, fsrv *Server) string {
	for _, s := range []*Server{srv, fsrv} {
		if s == nil || s.HW == nil || s.HW.Cores <= 0 || s.HW.Cores > hsSmallCores {
			continue
		}
		if methodEmulatedOn(m, s.Arch) {
			return fmt.Sprintf("%s runs emulated on %s (%s, %d cores)", m.Title, s.Name, s.Arch, s.HW.Cores)
		}
	}
	return ""
}

// hsLeaveOutForCost: auto mode doesn't add m over f to t's standby paths (see above). have
// lists the paths that run now; they stay.
func (a *App) hsLeaveOutForCost(t *Tunnel, m *Method, f string, have map[string]bool) string {
	key := m.ID + "|" + f
	if have[key] {
		return ""
	}
	var srv, fsrv *Server
	want := false
	a.store.View(func(*State) { want = contains(t.HSWant, key) })
	if want {
		return ""
	}
	if why := a.tpkARMRoute(m, t.ServerID, t.ForeignID); why != "" {
		return why // never by itself, cheaper paths or not (see tpkARMWhy)
	}
	srv, fsrv = a.store.Server(t.ServerID), a.store.Server(t.ForeignID)
	why := hsCostlyOn(m, srv, fsrv)
	if why == "" {
		return ""
	}
	// cheaper paths that worked on this route's benchmark
	cheap := 0
	for _, fam := range a.routeFamilies(t) {
		for _, r := range a.benchResults(t.ServerID, t.ForeignID, fam) {
			o := methodByID[r.Method]
			if !r.OK || r.Score <= 0 || o == nil || (o.ID == m.ID && fam == f) || hsCostlyOn(o, srv, fsrv) != "" || !a.hsCandidateBase(t, o, fam) {
				continue
			}
			cheap++
		}
	}
	if cheap < hsCheapEnough {
		return ""
	}
	return why
}

// hsWantPath records that the user asked for mid|fam on t by hand (or, on, takes it off).
func (a *App) hsWantPath(t *Tunnel, key string, on bool) {
	_ = a.store.Update(func(*State) error {
		var keep []string
		for _, k := range t.HSWant {
			if k != key {
				keep = append(keep, k)
			}
		}
		if on {
			keep = append(keep, key)
		}
		t.HSWant = keep
		return nil
	})
}

// TP Tunnel on ARM: the TP core (tpk, tpk_rev) is an x86-only vendor binary, and on an aarch64
// server it runs under /opt/tpk/qemu-x86_64. Measured 2026-12-01 on NL1 (2 cores) and
// usa-kharej (4 cores): each emulated tpk-agent took ~0.4–1.1 of a core and was slower than
// BackPack reverse on the same route. So nothing automatic adds it where either side is ARM —
// not hot-standby auto mode (hsPlan, Repair's path update), not the failover, not the weekly
// benchmark — whatever the core count. A path the user picks by hand (Apply, "use", put back,
// HSWant) still runs, and one that runs already is kept.

// tpkARMWhy says why m is never added by itself on the route srv → fsrv ("" = it may be).
// fsrv nil: the tunnel ends on this panel host (hostArch).
func tpkARMWhy(m *Method, srv, fsrv *Server, hostArch string) string {
	if m == nil || (m.ID != "tpk" && m.ID != "tpk_rev") {
		return ""
	}
	if fsrv == nil {
		fsrv = &Server{Name: "this panel host", Arch: hostArch}
	}
	for _, s := range []*Server{srv, fsrv} {
		if s != nil && archIsARM(s.Arch) {
			return fmt.Sprintf("%s runs under an emulator on %s (%s) and fills the CPU", m.Title, s.Name, s.Arch)
		}
	}
	return ""
}

// tpkARMRoute is tpkARMWhy for the route iran → foreign ("" = this panel host).
func (a *App) tpkARMRoute(m *Method, iran, foreign string) string {
	if m == nil || (m.ID != "tpk" && m.ID != "tpk_rev") {
		return ""
	}
	var fsrv *Server
	if foreign != "" {
		if fsrv = a.store.Server(foreign); fsrv == nil {
			return ""
		}
	}
	return tpkARMWhy(m, a.store.Server(iran), fsrv, runtime.GOARCH)
}

// tpkARMRouteLocked is tpkARMRoute inside a store callback.
func tpkARMRouteLocked(st *State, m *Method, iran, foreign string) string {
	if m == nil || (m.ID != "tpk" && m.ID != "tpk_rev") {
		return ""
	}
	find := func(id string) *Server {
		for _, s := range st.Servers {
			if s.ID == id {
				return s
			}
		}
		return nil
	}
	var fsrv *Server
	if foreign != "" {
		if fsrv = find(foreign); fsrv == nil {
			return ""
		}
	}
	return tpkARMWhy(m, find(iran), fsrv, runtime.GOARCH)
}
