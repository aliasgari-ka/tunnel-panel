package main

import (
	"strings"
	"testing"
	"time"
)

// the raw keyless Gemini page through the home exit on 2026-12-04 (the part that matters)
const gemHomeIRPage = `..."vCjA5b":"","vXmutd":"%.@.\"IR\",\"ZZ\",\"KgpMwADAIlMAZ21ob21lMQ\\u003d\\u003d\"]","wM456e":false,...`

func TestGemPageCC(t *testing.T) {
	for _, c := range []struct{ page, want string }{
		{gemHomeIRPage, "IR"},
		{`"vXmutd":"%.@.\"DE\",\"ZZ\"]"`, "DE"},
		{`"vXmutd":"%.@.\"ZZ\",\"ZZ\"]"`, "ZZ"},
		{`"vXmutd":""`, ""},
		{`no page data`, ""},
		{`"other":"\"US\"","vXmutd":"%.@.\"TR\"]"`, "TR"}, // never a code of another key
	} {
		if got := gemPageCC([]byte(c.page)); got != c.want {
			t.Errorf("gemPageCC(%q) = %q, want %q", c.page, got, c.want)
		}
	}
}

func TestGemHomeCCNote(t *testing.T) {
	g := &gemHomeCCT{}
	t0 := time.Date(2026, 12, 4, 18, 0, 0, 0, time.UTC)
	if m := g.note("DE", "x", t0); m != "" {
		t.Fatalf("a good country is not told: %q", m)
	}
	m := g.note("IR", "the panel host's own IPv6 2a0a::1", t0.Add(time.Hour))
	if !strings.Contains(m, "Iran") || !strings.Contains(m, "2a0a::1") {
		t.Fatalf("Iran must be told with the exit: %q", m)
	}
	if m := g.note("IR", "x", t0.Add(2*time.Hour)); m != "" {
		t.Fatalf("told again within a day: %q", m)
	}
	if m := g.note("", "x", t0.Add(3*time.Hour)); m != "" || g.CC != "IR" {
		t.Fatalf("an empty reading changes nothing: %q %q", m, g.CC)
	}
	if s := g.snapshot(); s["bad"] != true || s["cc"] != "IR" {
		t.Fatalf("snapshot %v", s)
	}
	if m := g.note("IR", "x", t0.Add(26*time.Hour)); m == "" {
		t.Fatal("still bad a day later: told again")
	}
	if m := g.note("DE", "x", t0.Add(27*time.Hour)); !strings.Contains(m, "again") {
		t.Fatalf("back to a served country is told: %q", m)
	}
	if m := g.note("DE", "x", t0.Add(28*time.Hour)); m != "" {
		t.Fatalf("good twice is told once: %q", m)
	}
	if m := g.note("ZZ", "x", t0.Add(29*time.Hour)); !strings.Contains(m, "no country") {
		t.Fatalf("ZZ (nowhere) is a refusal too: %q", m)
	}
}

func TestGemHomeCCDue(t *testing.T) {
	g := &gemHomeCCT{}
	t0 := time.Date(2026, 12, 4, 18, 0, 0, 0, time.UTC)
	if !g.due(t0) {
		t.Fatal("first reading is due")
	}
	// the page did not answer: not asked again every account tick, but an hour later
	if g.due(t0.Add(10 * time.Minute)) {
		t.Fatal("asked again within the hour")
	}
	if !g.due(t0.Add(gemHomeCCEvery)) {
		t.Fatal("due after an hour")
	}
}
