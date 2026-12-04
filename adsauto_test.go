package main

import (
	"testing"
	"time"
)

func TestAdsWant(t *testing.T) {
	before := adsAllFrom.Add(-time.Hour)
	after := adsAllFrom.Add(time.Hour)
	for _, c := range []struct {
		set  string
		now  time.Time
		want bool
	}{
		{"", before, false}, {"", after, true},
		{"on", before, true}, {"on", after, true},
		{"off", before, false}, {"off", after, false},
	} {
		if got := adsWant(&Server{AdBlock: c.set}, c.now); got != c.want {
			t.Errorf("adsWant(%q, %v) = %v, want %v", c.set, c.now, got, c.want)
		}
	}
}

func TestAdsAllFromIsTwoDaysOn(t *testing.T) {
	// the whole fleet follows the trial servers on the night of 2026-12-07, Tehran
	if y, m, d := adsAllFrom.In(wpTehran).Date(); y != 2026 || m != 12 || d != 7 {
		t.Fatalf("adsAllFrom = %v", adsAllFrom)
	}
}

func TestAdsAction(t *testing.T) {
	night := time.Date(2026, 12, 8, 4, 0, 0, 0, wpTehran)
	day := time.Date(2026, 12, 8, 14, 0, 0, 0, wpTehran)
	early := time.Date(2026, 12, 6, 4, 0, 0, 0, wpTehran)
	if !wpIsNight(night) || wpIsNight(day) {
		t.Fatal("test hours are not night/day")
	}
	for _, c := range []struct {
		name   string
		set    string
		pin, n int
		now    time.Time
		want   string
	}{
		{"default, before the date: nothing (trial servers keep theirs)", "", 1, 0, early, ""},
		{"default, before the date, already on: kept", "", 1, 5000, early, ""},
		{"default after the date waits for the night", "", 1, 0, day, "wait"},
		{"default at night: on", "", 1, 0, night, "on"},
		{"default, no pin yet: on (the pin comes first)", "", 0, 0, night, "on"},
		{"default never undoes the owner's own DNS", "", 3, 0, night, "owner-off"},
		{"hand on: at once, even by day", "on", 1, 0, day, "on"},
		{"hand on over the owner's DNS", "on", 3, 0, day, "on"},
		{"hand on, already on", "on", 1, 200000, day, ""},
		{"hand off is held", "off", 1, 200000, day, "off"},
		{"hand off, already off", "off", 1, 0, night, ""},
		{"default never turns it off", "", 1, 200000, early, ""},
	} {
		if got := adsAction(&Server{AdBlock: c.set}, c.pin, c.n, c.now); got != c.want {
			t.Errorf("%s: adsAction = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestAdsNewChoice(t *testing.T) {
	a := &Server{ID: "a", IPv4: "1.2.3.4", AdBlock: "off"}
	b := &Server{ID: "b", IPv4: "1.2.3.4"}
	c := &Server{ID: "c", IPv4: "5.6.7.8"}
	st := &State{Servers: []*Server{a, b, c}}
	if got := adsNewChoice(st, b); got != "off" {
		t.Errorf("second entry of a machine takes its choice: got %q", got)
	}
	if got := adsNewChoice(st, c); got != "on" {
		t.Errorf("new server is on by default: got %q", got)
	}
	d := &Server{ID: "d", IPv4: "9.9.9.9", AdBlock: "off"}
	if got := adsNewChoice(st, d); got != "off" {
		t.Errorf("an entry's own choice is kept: got %q", got)
	}
}

func TestAdsParse(t *testing.T) {
	pin, n, ok := adsParse([]string{"noise", "A 1 206799", "__RC=0"})
	if !ok || pin != 1 || n != 206799 {
		t.Fatalf("got %d %d %v", pin, n, ok)
	}
	if _, _, ok := adsParse([]string{"A x y"}); ok {
		t.Fatal("bad line parsed")
	}
}

func TestDnsAdsCount(t *testing.T) {
	if n := dnsAdsCount([]string{"206799 ad domains are refused (CATEGORY-ADS-ALL, 7931 MB RAM)", "__RC=0"}); n != 206799 {
		t.Fatalf("n = %d", n)
	}
	if n := dnsAdsCount([]string{"ads are not blocked any more"}); n != 0 {
		t.Fatalf("n = %d", n)
	}
}

// the API's hand choice goes on every entry of the machine (an owner's copy too)
func TestAdsSetChoiceBothEntries(t *testing.T) {
	app := igHuntApp(t, &Server{ID: "x1", IPv4: "1.1.1.1", Igproxy: true, Role: "foreign"},
		&Server{ID: "x2", IPv4: "1.1.1.1", Owner: "arshad", Igproxy: true, Role: "foreign"},
		&Server{ID: "x3", IPv4: "2.2.2.2", Igproxy: true, Role: "foreign"})
	app.adsSetChoice(&Server{ID: "x2", IPv4: "1.1.1.1"}, "off")
	app.store.View(func(st *State) {
		for _, x := range st.Servers {
			want := map[string]string{"x1": "off", "x2": "off", "x3": ""}[x.ID]
			if x.AdBlock != want {
				t.Errorf("%s AdBlock = %q, want %q", x.ID, x.AdBlock, want)
			}
		}
	})
}
