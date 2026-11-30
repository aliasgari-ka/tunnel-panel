package main

import (
	"errors"
	"net/http"
	"strings"
)

// A machine shared with the panel owner.
//
// Another account may list a machine the admin also lists (Arshad's "nl" is هلند1, his "usa" is
// usa-kharej). On 2026-11-30 21:50 UTC the "nl" entry set Instagram to WARP IPv6 and then back to
// Auto on the admin's machine. Now such an account sees the machine's IG Routing read-only: every
// IG Routing change on it (exits, WARP, pins, auto/manual, agent actions, outbounds, sites) answers
// 403, and "all" leaves it out. The admin changes everything as before.

const igSharedMsg = "This server is shared with the panel owner; only the owner can change its routing. " +
	"این سرور با مدیر پنل مشترک است؛ فقط مدیر می‌تواند مسیرهای آن را تغییر دهد."

var errIGShared = errors.New(igSharedMsg)

// igReadActs: the IG Routing actions that only look; they run on a shared machine too.
var igReadActs = map[string]bool{
	"status": true, "status_short": true, "proxy_list": true, "warp_list": true, "warp_ls": true,
	"custom_list": true, "routes": true, "google_countries": true, "panel_check": true, "diag": true,
	"settings": true, "logs": true, "gemusers": true, "recent": true, "watch": true,
}

// ownerIsAdminLocked: "" is the admin's; a named owner is an admin when its account is one.
func ownerIsAdminLocked(st *State, owner string) bool {
	if owner == "" {
		return true
	}
	for _, u := range st.Users {
		if u.Username == owner {
			return isAdminRole(u.Role)
		}
	}
	return false
}

// machineAddrs: the addresses that name this machine (IPv4, IPv6, SSH host).
func machineAddrs(x *Server) []string {
	var out []string
	for _, a := range []string{x.IPv4, x.IPv6, x.SSHHost} {
		a = strings.ToLower(strings.Trim(strings.TrimSpace(a), "[]"))
		if a != "" {
			out = append(out, a)
		}
	}
	return out
}

func sameMachine(a, b *Server) bool {
	for _, p := range machineAddrs(a) {
		for _, q := range machineAddrs(b) {
			if p == q {
				return true
			}
		}
	}
	return false
}

// igSharedLocked: x is a non-admin account's entry for a machine an admin-owned entry also lists.
func igSharedLocked(st *State, x *Server) bool {
	if x == nil || ownerIsAdminLocked(st, x.Owner) {
		return false
	}
	for _, y := range st.Servers {
		if y.ID != x.ID && ownerIsAdminLocked(st, y.Owner) && sameMachine(x, y) {
			return true
		}
	}
	return false
}

func (a *App) igShared(x *Server) bool {
	shared := false
	a.store.View(func(st *State) { shared = igSharedLocked(st, x) })
	return shared
}

// igReadOnly: this account sees x's IG Routing but may not change it.
func (s *Server2) igReadOnly(admin bool, x *Server) bool {
	return !admin && s.app.igShared(x)
}

// igServerW: igServer for a request that changes the server.
func (s *Server2) igServerW(user string, admin bool, id string) (*Server, error) {
	x, err := s.igServer(user, admin, id)
	if err != nil {
		return nil, err
	}
	if s.igReadOnly(admin, x) {
		return nil, errIGShared
	}
	return x, nil
}

// igTargetsW: igTargets for a request that changes the servers. "all" leaves the shared ones
// out; naming one is refused.
func (s *Server2) igTargetsW(user string, admin bool, srv any, view string) ([]*Server, error) {
	if v, ok := srv.(string); ok && v == "all" {
		out := s.igServersOfW(user, admin, view)
		if len(out) == 0 && len(s.igServersOf(user, admin, view)) > 0 {
			return nil, errIGShared
		}
		return out, nil
	}
	tl, err := s.igTargets(user, admin, srv, view)
	if err != nil {
		return nil, err
	}
	for _, x := range tl {
		if s.igReadOnly(admin, x) {
			return nil, errIGShared
		}
	}
	return tl, nil
}

// igServersOfW: igServersOf without the servers this account may only look at.
func (s *Server2) igServersOfW(user string, admin bool, view string) []*Server {
	all := s.igServersOf(user, admin, view)
	if admin {
		return all
	}
	out := all[:0:0]
	for _, x := range all {
		if !s.app.igShared(x) {
			out = append(out, x)
		}
	}
	return out
}

// igErr answers err with code, or 403 when the server is shared with the owner.
func igErr(w http.ResponseWriter, code int, err error) {
	if errors.Is(err, errIGShared) {
		code = http.StatusForbidden
	}
	httpErr(w, code, err.Error())
}
