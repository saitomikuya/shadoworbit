package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"snell-panel/internal/panel/store"
)

func deliveryHarness(t *testing.T, sink http.HandlerFunc, interval time.Duration) (*Engine, *store.WebhookChannel, *bytes.Buffer) {
	t.Helper()
	db := openWebhookTestStore(t)
	srv := httptest.NewServer(sink)
	t.Cleanup(srv.Close)
	ch := &store.WebhookChannel{Name: "loopback", Provider: "custom", URL: srv.URL + "/hook?token=private-value",
		SubscribedEvents: []string{"*"}, Enabled: true}
	if err := db.CreateWebhookChannel(context.Background(), ch); err != nil {
		t.Fatal(err)
	}
	logs := new(bytes.Buffer)
	e := NewEngine(db, srv.Client(), WithRetryInterval(interval), WithLogger(slog.New(slog.NewTextHandler(logs, nil))))
	t.Cleanup(e.Close)
	return e, ch, logs
}

func TestCooldownOnlyAfterSuccessfulDelivery(t *testing.T) {
	var attempts atomic.Int32
	e, ch, logs := deliveryHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			http.Error(w, "provider-private-value", 503)
			return
		}
		w.WriteHeader(204)
	}, 5*time.Millisecond)
	event := AlertEvent{Type: EventNodeOffline, TargetType: TargetTypeNode, TargetID: 14}
	for range 20 {
		e.Notify(t.Context(), event)
	}
	e.Wait()
	e.Notify(t.Context(), event)
	e.Wait()
	state, skipped := e.Status()
	got := state[ch.ID]
	if attempts.Load() != 2 || skipped != 0 || got.State != "delivered" || got.Attempt != 2 || got.NextRetry != nil || got.Error != "" {
		t.Fatalf("attempts=%d dropped=%d state=%+v", attempts.Load(), skipped, got)
	}
	if strings.Contains(logs.String(), "private-value") {
		t.Fatal("URL or response body in delivery log")
	}
}

func TestPermanentFailureDoesNotStartCooldown(t *testing.T) {
	var attempts atomic.Int32
	e, ch, _ := deliveryHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			http.Error(w, "invalid config body", 400)
			return
		}
		w.WriteHeader(200)
	}, time.Millisecond)
	event := AlertEvent{Type: EventConfigError, TargetType: TargetTypeNode, TargetID: 17}
	e.Notify(t.Context(), event)
	e.Wait()
	state, _ := e.Status()
	if state[ch.ID].Error != "HTTP 400" || state[ch.ID].State != "failed" || attempts.Load() != 1 {
		t.Fatalf("bad failure %+v", state)
	}
	e.Notify(t.Context(), event)
	e.Wait()
	state, _ = e.Status()
	if attempts.Load() != 2 || state[ch.ID].State != "delivered" {
		t.Fatalf("no new delivery: %+v", state)
	}
}

func TestRecoveryCancelsObsoleteRetry(t *testing.T) {
	var alerts, resolved atomic.Int32
	started := make(chan struct{}, 1)
	e, ch, _ := deliveryHarness(t, func(w http.ResponseWriter, r *http.Request) {
		var v AlertEvent
		if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
			t.Error(err)
			return
		}
		if v.Resolved {
			resolved.Add(1)
			return
		}
		alerts.Add(1)
		http.Error(w, "unavailable", 503)
		select {
		case started <- struct{}{}:
		default:
		}
	}, 2*time.Second)
	e.Notify(t.Context(), AlertEvent{Type: EventNodeOffline, TargetType: TargetTypeNode, TargetID: 1})
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("missing first attempt")
	}
	e.Notify(t.Context(), AlertEvent{Type: EventNodeOnline, TargetType: TargetTypeNode, TargetID: 1, Resolved: true})
	e.Wait()
	state, _ := e.Status()
	if alerts.Load() != 1 || resolved.Load() != 1 || state[ch.ID].Event != EventNodeOnline {
		t.Fatalf("stale retry: failed=%d recovered=%d state=%+v", alerts.Load(), resolved.Load(), state)
	}
}

func TestRetriesBoundedAndDisabledChannelsStop(t *testing.T) {
	var calls atomic.Int32
	e, ch, _ := deliveryHarness(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "busy", 429)
	}, 50*time.Millisecond)
	evt := AlertEvent{Type: EventTrafficWarning, TargetType: TargetTypeNode, TargetID: 2}
	e.Notify(t.Context(), evt)
	e.Wait()
	state, _ := e.Status()
	if calls.Load() != maxAttempts || state[ch.ID].State != "failed" {
		t.Fatalf("unexpected retry count %+v", state)
	}
	e.Notify(t.Context(), evt)
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() == maxAttempts && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	ch.Enabled = false
	if err := e.store.(*store.Store).UpdateWebhookChannel(t.Context(), ch); err != nil {
		t.Fatal(err)
	}
	e.Wait()
	if calls.Load() != maxAttempts+1 {
		t.Fatalf("retry to disabled channel: %d", calls.Load())
	}
}

func TestInfoNotificationsSkipCooldownAndCancelFailingUpdate(t *testing.T) {
	var ddnsCalls, failCalls, okCalls atomic.Int32
	started := make(chan struct{}, 1)
	e, ch, _ := deliveryHarness(t, func(w http.ResponseWriter, r *http.Request) {
		var v AlertEvent
		if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
			t.Error(err)
			return
		}
		if v.Type == EventNodeDDNSUpdated {
			ddnsCalls.Add(1)
			return
		}
		if v.Type == EventKernelUpdate && v.Severity == SeverityCritical {
			failCalls.Add(1)
			http.Error(w, "unavailable", 503)
			select {
			case started <- struct{}{}:
			default:
			}
			return
		}
		if v.Type == EventKernelUpdate && v.Severity == SeverityInfo {
			okCalls.Add(1)
			return
		}
	}, 2*time.Second)

	infoEvt := AlertEvent{Type: EventNodeDDNSUpdated, Severity: SeverityInfo, TargetType: TargetTypeNode, TargetID: 7, Resolved: false}
	e.Notify(t.Context(), infoEvt)
	e.Wait()
	e.Notify(t.Context(), infoEvt)
	e.Wait()
	if ddnsCalls.Load() != 2 {
		t.Fatalf("expected info notifications to bypass cooldown, got %d", ddnsCalls.Load())
	}

	e.Notify(t.Context(), AlertEvent{Dimension: "sing-box", Type: EventKernelUpdate, Severity: SeverityCritical, TargetType: TargetTypeNode, TargetID: 7, Resolved: false})
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("missing first kernel_update failure attempt")
	}
	e.Notify(t.Context(), AlertEvent{Dimension: "sing-box", Type: EventKernelUpdate, Severity: SeverityInfo, TargetType: TargetTypeNode, TargetID: 7, Resolved: false})
	e.Wait()
	state, _ := e.Status()
	if failCalls.Load() != 1 || okCalls.Load() != 1 || state[ch.ID].Event != EventKernelUpdate || state[ch.ID].State != "delivered" {
		t.Fatalf("expected info kernel_update to cancel failing retry: fail=%d ok=%d state=%+v", failCalls.Load(), okCalls.Load(), state)
	}
}
