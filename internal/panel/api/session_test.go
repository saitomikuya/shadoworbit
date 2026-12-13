package api

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRoutesRedactSecrets(t *testing.T) {
	var log bytes.Buffer
	s := server{logger: slog.New(slog.NewJSONHandler(&log, nil))}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /s/u/{token}", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("fail") {
			panic(r.URL.String())
		}
		w.WriteHeader(200)
	})
	handler := s.recoverMiddleware(s.loggingMiddleware(mux))
	for _, suffix := range []string{"", "/filename", "?fail=1"} {
		r := httptest.NewRequest("GET", "/s/u/TEST-SENSITIVE"+suffix, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Header().Get("Cache-Control") != "private, no-store" || strings.Contains(w.Body.String(), "TEST-SENSITIVE") {
			t.Fatal("unprotected response")
		}
	}
	if strings.Contains(log.String(), "TEST-SENSITIVE") || !strings.Contains(log.String(), "/s/u/{token}") || !strings.Contains(log.String(), "panic_type") {
		t.Fatal("unexpected route logging")
	}
}

func TestLoginGuardCooldown(t *testing.T) {
	var g loginGuard
	req := httptest.NewRequest("POST", "/", nil)
	req.RemoteAddr = "192.0.2.1:1234"
	for i := 0; i < 6; i++ {
		finish, ok := g.begin(httptest.NewRecorder(), req)
		if !ok {
			t.Fatal("unexpected rate limit")
		}
		finish(true)
	}
	req.Header.Set("X-Forwarded-For", "192.0.2.2")
	w := httptest.NewRecorder()
	if _, ok := g.begin(w, req); ok || w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatal("not throttled")
	}
	g.byIP["192.0.2.1"] = attempts{count: 6, until: time.Now().Add(-time.Second)}
	finish, ok := g.begin(w, req)
	if !ok {
		t.Fatal("cooldown did not expire")
	}
	finish(false)
}
