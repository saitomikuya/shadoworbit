package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestReadyNeedsSweepAndAuthStore(t *testing.T) {
	env := newTestEnv(t, nil, "")
	check := func(want int, wantBody string) {
		t.Helper()
		code, h, b := env.do(http.MethodGet, "/readyz", "", nil)
		if code != want || strings.TrimSpace(string(b)) != wantBody || !strings.Contains(h.Get("Cache-Control"), "no-store") {
			t.Fatalf("unexpected ready status %d body %s", code, b)
		}
	}
	check(503, `{"status":"unavailable"}`)
	env.sched.Start(context.Background())
	defer env.sched.Stop()
	deadline := time.Now().Add(4 * time.Second)
	for !env.sched.Ready() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	check(200, `{"status":"ready"}`)
	if _, err := env.store.DB().Exec("UPDATE system_settings SET value='' WHERE key='jwt_secret'"); err != nil {
		t.Fatal(err)
	}
	check(503, `{"status":"unavailable"}`)
	if st, _, _ := env.do(http.MethodGet, "/healthz", "", nil); st != 200 {
		t.Fatal("liveness depends on readiness")
	}
}
