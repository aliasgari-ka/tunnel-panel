package main

import "testing"

// The v2 core's non-ipx modes never carry users (see methodPremium), so the benchmark
// tries only other IPX carriers for Premium: every alternative keeps mode ipx.
func TestPremiumAltsStayIPX(t *testing.T) {
	alts := methodPremium.Alts("v4")
	if len(alts) == 0 {
		t.Fatal("Premium has no alternative carriers")
	}
	for _, alt := range alts {
		if m, ok := alt["mode"]; ok && m != "ipx" {
			t.Errorf("alternative %v leaves ipx", alt)
		}
		if alt["profile"] == "" {
			t.Errorf("alternative %v changes no carrier", alt)
		}
		if !benchIsL3(methodPremium, alt) {
			t.Errorf("alternative %v is not an L3 (ipx) path", alt)
		}
	}
	if f := methodField(methodPremium, "mode"); f == nil || f.Help == "" {
		t.Error("the Mode field doesn't say that only ipx carries users")
	}
}
