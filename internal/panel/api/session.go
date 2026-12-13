package api

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const sessionCookie = "shadoworbit_session"

// Cookie authentication is opt-in for the SPA. CLI clients continue to use
// explicit Bearer tokens. An HTML form cannot supply the custom header.
func browserRequest(r *http.Request) bool {
	if r.Header.Get("X-ShadowOrbit-Request") != "1" {
		return false
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" && !strings.EqualFold(origin, deriveBaseURL(r)) {
		return false
	}
	return true
}
func setSession(w http.ResponseWriter, r *http.Request, token string) {
	c := &http.Cookie{Name: sessionCookie, Value: token, Path: "/api/v1/", HttpOnly: true,
		Secure: r.TLS != nil || strings.HasPrefix(deriveBaseURL(r), "https://"), SameSite: http.SameSiteStrictMode}
	if token == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

func (s *server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !browserRequest(r) {
		writeError(w, http.StatusForbidden, "same-origin request required")
		return
	}
	setSession(w, r, "")
	w.WriteHeader(http.StatusNoContent)
}

// Do not trust client-supplied X-Forwarded-For. A reverse proxy shares the
// source budget, and may additionally rate-limit by verified source address.
type loginGuard struct {
	mu      sync.Mutex
	byIP    map[string]attempts
	global  attempts
	running int
}
type attempts struct {
	count int
	until time.Time
}

func (a attempts) active(now time.Time) attempts {
	if now.Before(a.until) {
		return a
	}
	return attempts{until: now.Add(time.Minute)}
}
func (g *loginGuard) begin(w http.ResponseWriter, r *http.Request) (func(bool), bool) {
	addr, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		addr = r.RemoteAddr
	}
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.byIP == nil {
		g.byIP = make(map[string]attempts)
	}
	if !now.Before(g.global.until) {
		for k, a := range g.byIP {
			if !now.Before(a.until) {
				delete(g.byIP, k)
			}
		}
	}
	g.global = g.global.active(now)
	local := g.byIP[addr].active(now)
	if local.count >= 6 || g.global.count >= 48 || g.running >= 6 {
		wait := 1
		if local.count >= 6 {
			wait = int(local.until.Sub(now).Seconds()) + 1
		}
		if g.global.count >= 48 {
			wait = max(wait, int(g.global.until.Sub(now).Seconds())+1)
		}
		w.Header().Set("Retry-After", strconv.Itoa(wait))
		writeError(w, http.StatusTooManyRequests, "登录尝试过多，请稍后再试")
		return nil, false
	}
	g.running++
	return func(failed bool) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.running--
		if !failed {
			delete(g.byIP, addr)
			return
		}
		now := time.Now()
		a := g.byIP[addr].active(now)
		a.count++
		g.byIP[addr] = a
		g.global = g.global.active(now)
		g.global.count++
	}, true
}
