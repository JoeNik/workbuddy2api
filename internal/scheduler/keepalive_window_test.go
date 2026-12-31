package scheduler

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/upstream"
)

func TestScheduledKeepaliveSkipsFreshTokenAndRefreshesDueTokens(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"code":0,"data":{"accessToken":"rotated","expiresIn":3600}}`))
	}))
	defer srv.Close()

	p := pool.New("")
	fresh := &auth.Auth{UID: "fresh", AccessToken: "fresh-at", RefreshToken: "fresh-rt", ExpiresAt: time.Now().Add(14 * 24 * time.Hour).Unix()}
	due := &auth.Auth{UID: "due", AccessToken: "due-at", RefreshToken: "due-rt", ExpiresAt: time.Now().Add(24 * time.Hour).Unix()}
	noExpiry := &auth.Auth{UID: "no-expiry", AccessToken: "no-exp-at", RefreshToken: "no-exp-rt"}
	for _, a := range []*auth.Auth{fresh, due, noExpiry} {
		p.Add(a)
	}
	up := &upstream.Client{HTTP: srv.Client(), ChatBaseCN: srv.URL}
	s := New(Config{Pool: p, Upstream: up, KeepaliveRefreshWindow: 7 * 24 * time.Hour})

	s.runKeepaliveScheduled()

	if got := calls.Load(); got != 2 {
		t.Fatalf("scheduled refresh calls=%d, want only due and no-expiry accounts", got)
	}
	if fresh.AccessTokenValue() != "fresh-at" {
		t.Fatal("fresh token was rotated outside the keepalive window")
	}
	if due.AccessTokenValue() != "rotated" || noExpiry.AccessTokenValue() != "rotated" {
		t.Fatal("due accounts were not refreshed")
	}
}

func TestManualKeepaliveRefreshesAllAccounts(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"code":0,"data":{"accessToken":"rotated","expiresIn":3600}}`))
	}))
	defer srv.Close()

	p := pool.New("")
	p.Add(&auth.Auth{UID: "fresh", AccessToken: "fresh-at", RefreshToken: "fresh-rt", ExpiresAt: time.Now().Add(14 * 24 * time.Hour).Unix()})
	up := &upstream.Client{HTTP: srv.Client(), ChatBaseCN: srv.URL}
	s := New(Config{Pool: p, Upstream: up, KeepaliveRefreshWindow: 7 * 24 * time.Hour})

	s.RunKeepaliveNow()

	if got := calls.Load(); got != 1 {
		t.Fatalf("manual refresh calls=%d, want full sweep", got)
	}
}
