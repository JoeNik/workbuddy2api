package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/upstream"
)

func writeTempAuthForHandler(t *testing.T, uid, at, rt string, expiresAt int64) *auth.Auth {
	t.Helper()
	path := filepath.Join(t.TempDir(), "workbuddy-"+uid+".json")
	raw, _ := json.Marshal(map[string]any{
		"auth": map[string]any{
			"accessToken": at, "refreshToken": rt, "expiresAt": expiresAt,
		},
		"account": map[string]any{"uid": uid},
	})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := auth.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	a.FilePath = path
	return a
}

func TestChatBareHTML401NeverSpendsRefreshNorDisables(t *testing.T) {
	for _, body := range []string{
		`<html><head><title>401 Authorization Required</title></head><body>openresty</body></html>`,
		`{"error":"invalid_token","error_description":"token expired"}`,
	} {
		a := &auth.Auth{
			UID: "u1", AccessToken: "at1", RefreshToken: "rt1",
			ExpiresAt: time.Now().Add(2 * time.Hour).Unix(),
		}
		p := testPoolWith(a)
		var chatCalls, refreshCalls atomic.Int32
		up := &upstream.Client{
			HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.HasSuffix(r.URL.Path, "/refresh") {
					refreshCalls.Add(1)
					return &http.Response{
						StatusCode: 200,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"code":0,"data":{"accessToken":"nat","refreshToken":"nrt","expiresIn":3600}}`)),
					}, nil
				}
				chatCalls.Add(1)
				return &http.Response{
					StatusCode: 401,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			})},
			ChatBaseCN:    "https://fake.example",
			BillingBaseCN: "https://fake.example",
		}
		h := NewHandler(Config{Pool: p, Upstream: up})
		for i := 0; i < pool.SessionDeadThreshold()+1; i++ {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
				strings.NewReader(`{"model":"glm-5.2","messages":[]}`)))
		}
		if got := refreshCalls.Load(); got != 0 {
			t.Errorf("body=%.40s: chat 401 triggered %d refresh calls, want 0", body, got)
		}
		if chatCalls.Load() == 0 {
			t.Errorf("body=%.40s: chat endpoint never called", body)
		}
		st, ok := p.Status("u1")
		if !ok || st.Disabled || st.ManualDisabled {
			t.Errorf("body=%.40s: account penalized/disabled after 401: %+v", body, st)
		}
	}
}

func TestPreRefreshInvalidGrantCountedAsSessionDead(t *testing.T) {
	a := writeTempAuthForHandler(t, "u-ig-h", "at1", "rt1", 1)
	p := testPoolWith(a)
	var refreshCalls, chatCalls atomic.Int32
	up := &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.HasSuffix(r.URL.Path, "/refresh") {
				refreshCalls.Add(1)
				return &http.Response{
					StatusCode: 401,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"code":12153,"msg":"invalid_grant: refresh token revoked"}`)),
				}, nil
			}
			chatCalls.Add(1)
			return &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
				Body:       io.NopCloser(strings.NewReader(sseOK)),
			}, nil
		})},
		ChatBaseCN:    "https://fake.example",
		BillingBaseCN: "https://fake.example",
	}
	h := NewHandler(Config{Pool: p, Upstream: up})
	threshold := pool.SessionDeadThreshold()
	for i := 0; i < threshold; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
			strings.NewReader(`{"model":"glm-5.2","messages":[]}`)))
		st, _ := p.Status(a.UID)
		if want := i+1 == threshold; st.Disabled != want {
			t.Fatalf("attempt %d Disabled=%v, want %v (%+v)", i+1, st.Disabled, want, st)
		}
	}
	if got := refreshCalls.Load(); got != int32(threshold) {
		t.Errorf("refresh calls = %d, want %d (no breaker cooldown masking)", got, threshold)
	}
	if got := chatCalls.Load(); got != 0 {
		t.Errorf("chat called %d times despite failed pre-refresh", got)
	}
}

func TestPreRefreshBare12153SoftCoolsWithBackoff(t *testing.T) {
	a := writeTempAuthForHandler(t, "u-b12153-h", "at1", "rt1", 1)
	p := testPoolWith(a)
	var refreshCalls atomic.Int32
	up := &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			refreshCalls.Add(1)
			return &http.Response{
				StatusCode: 401,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"code":12153,"msg":"token temporarily unavailable"}`)),
			}, nil
		})},
		ChatBaseCN:    "https://fake.example",
		BillingBaseCN: "https://fake.example",
	}
	h := NewHandler(Config{Pool: p, Upstream: up})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader(`{"model":"glm-5.2","messages":[]}`)))

	st, _ := p.Status(a.UID)
	if st.Disabled {
		t.Fatalf("bare 12153 pre-refresh disabled account: %+v", st)
	}
	if !st.Cooling || st.CoolKind != "soft_rate" {
		t.Fatalf("bare 12153 pre-refresh want soft cooldown (soft_rate), got %+v", st)
	}
	if st.CoolRemaining < 50 || st.CoolRemaining > 60 {
		t.Errorf("cool remaining = %ds, want ~60s (1m backoff step)", st.CoolRemaining)
	}

	// 紧接着第二枪：账号在冷却中，不应再去花 RT。
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/v1/chat/completions",
		strings.NewReader(`{"model":"glm-5.2","messages":[]}`)))
	if got := refreshCalls.Load(); got != 1 {
		t.Errorf("second immediate request spent another RT: refresh calls=%d want 1", got)
	}
}
