package main

import "testing"

// Every kin variant is a registered method, no method is in two kins, a kin stays inside one
// UI group, and the IDs are what they were (the UI merge must not rename anything stored).
func TestMethodKins(t *testing.T) {
	seen := map[string]string{}
	for _, k := range methodKins {
		if len(k.Variants) < 2 {
			t.Errorf("kin %s has %d variants", k.ID, len(k.Variants))
		}
		grp := ""
		for _, v := range k.Variants {
			m := methodByID[v[0]]
			if m == nil {
				t.Fatalf("kin %s: %s is no method", k.ID, v[0])
			}
			if o, ok := seen[v[0]]; ok {
				t.Errorf("%s is in kins %s and %s", v[0], o, k.ID)
			}
			seen[v[0]] = k.ID
			if m.Kin != k.ID || m.KinTitle != k.Title || m.Variant != v[1] || v[1] == "" {
				t.Errorf("%s: kin %q/%q/%q", m.ID, m.Kin, m.KinTitle, m.Variant)
			}
			if grp == "" {
				grp = m.Group
			} else if m.Group != grp {
				t.Errorf("kin %s spans groups %s and %s", k.ID, grp, m.Group)
			}
		}
	}
	for _, m := range methods {
		if _, ok := seen[m.ID]; !ok && (m.Kin != m.ID || m.Variant != "" || m.KinTitle != m.Title) {
			t.Errorf("%s alone: kin %q/%q/%q", m.ID, m.Kin, m.KinTitle, m.Variant)
		}
	}
	// 24 methods, 13 in the UI (the independent relay is its own)
	kins := map[string]bool{}
	for _, m := range methods {
		kins[m.Kin] = true
	}
	if len(methods) != 24 || len(kins) != 13 {
		t.Errorf("%d methods in %d kins, want 24 in 13", len(methods), len(kins))
	}
}
