package upstream

import (
	"encoding/json"
	"errors"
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
)

const refreshWaitFixture = `{"auth":{"accessToken":"old-at","refreshToken":"old-rt","expiresAt":1,"domain":""},"account":{"uid":"u1","enterpriseId":"e1"}}`

func loadRefreshWaitAuth(t *testing.T, path string) *auth.Auth {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	a, err := auth.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	a.FilePath = path
	return a
}

func writeRefreshWaitRecord(t *testing.T, path string, r refreshWaitRecord) {
	t.Helper()
	w, err := auth.OpenRefreshWait(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Replace(raw); err != nil {
		t.Fatal(err)
	}
}

func refreshWaitClient(srv *httptest.Server) *Client {
	c := New()
	c.HTTP, c.ChatHTTP = srv.Client(), srv.Client()
	c.ChatBaseCN = srv.URL
	return c
}

func TestRefreshSharedWaitBlocksSecondClientAfterTemporaryFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u1.json")
	if err := os.WriteFile(path, []byte(refreshWaitFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, `{"code":500,"msg":"temporary"}`, http.StatusInternalServerError)
	}))
	defer srv.Close()

	err := refreshWaitClient(srv).RefreshToken(loadRefreshWaitAuth(t, path))
	if err == nil {
		t.Fatal("expected temporary refresh failure")
	}
	wait, cached := RefreshBackoff(err)
	if cached || wait != refreshBackoffBase {
		t.Fatalf("backoff=(%s, cached=%v), want (%s, false)", wait, cached, refreshBackoffBase)
	}

	// A different process/client acquiring the lock must honor the durable wait
	// record instead of spending the one-time refresh token again.
	err = refreshWaitClient(srv).RefreshToken(loadRefreshWaitAuth(t, path))
	if err == nil {
		t.Fatal("second client should be delayed by shared wait")
	}
	wait, cached = RefreshBackoff(err)
	if !cached || wait <= 0 {
		t.Fatalf("second client backoff=(%s, cached=%v), want cached wait", wait, cached)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("shared wait allowed %d refresh requests, want 1", got)
	}
}

func TestRefreshSharedWaitPendingProtectsRefreshTokenAcrossAccessTokens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u1.json")
	if err := os.WriteFile(path, []byte(refreshWaitFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot := &auth.Auth{UID: "u1", EnterpriseID: "e1", RefreshToken: "old-rt", AccessToken: "some-other-at"}
	writeRefreshWaitRecord(t, path, refreshWaitRecord{
		Version: 1,
		Key:     refreshWaitKey(snapshot, true),
		State:   "pending",
		Until:   time.Now().Add(time.Minute).UnixMilli(),
	})
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.WriteString(w, `{"code":0,"data":{"accessToken":"new-at","refreshToken":"new-rt","expiresIn":3600}}`)
	}))
	defer srv.Close()

	err := refreshWaitClient(srv).RefreshToken(loadRefreshWaitAuth(t, path))
	if err == nil {
		t.Fatal("pending refresh should delay another client")
	}
	if wait, cached := RefreshBackoff(err); !cached || wait <= 0 {
		t.Fatalf("pending backoff=(%s, cached=%v), want cached wait", wait, cached)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("pending lease allowed %d refresh requests, want 0", got)
	}
}

func TestRefreshSharedWaitUnsavedAndInvalidRecordsBlock(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state string
		key   func(*auth.Auth) string
	}{
		{name: "unsaved", state: "unsaved", key: func(a *auth.Auth) string { return refreshWaitKey(a, true) }},
		{name: "invalid", state: "invalid", key: func(a *auth.Auth) string { return refreshWaitKey(a, false) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "workbuddy-u1.json")
			if err := os.WriteFile(path, []byte(refreshWaitFixture), 0o600); err != nil {
				t.Fatal(err)
			}
			a := loadRefreshWaitAuth(t, path)
			if tc.state == "invalid" {
				w, err := auth.OpenRefreshWait(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := w.Replace([]byte("not-json")); err != nil {
					t.Fatal(err)
				}
			} else {
				writeRefreshWaitRecord(t, path, refreshWaitRecord{
					Version: 1,
					Key:     tc.key(a),
					State:   tc.state,
				})
			}
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.WriteString(w, `{"code":0,"data":{"accessToken":"new-at","refreshToken":"new-rt","expiresIn":3600}}`)
			}))
			defer srv.Close()

			err := refreshWaitClient(srv).RefreshToken(a)
			if !errors.Is(err, ErrRefreshSuperseded) {
				t.Fatalf("err=%v, want ErrRefreshSuperseded", err)
			}
			if got := calls.Load(); got != 0 {
				t.Fatalf("%s wait record allowed %d refresh requests, want 0", tc.name, got)
			}
		})
	}
}

func TestRefreshSharedWaitExpiredAdvancesBackoffStep(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u1.json")
	if err := os.WriteFile(path, []byte(refreshWaitFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	a := loadRefreshWaitAuth(t, path)
	writeRefreshWaitRecord(t, path, refreshWaitRecord{
		Version: 1,
		Key:     refreshWaitKey(a, false),
		State:   "wait",
		Until:   time.Now().Add(-time.Second).UnixMilli(),
		Step:    60,
	})
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, `{"code":500,"msg":"temporary"}`, http.StatusInternalServerError)
	}))
	defer srv.Close()

	err := refreshWaitClient(srv).RefreshToken(a)
	if err == nil {
		t.Fatal("expected temporary refresh failure")
	}
	wait, cached := RefreshBackoff(err)
	if cached || wait != 2*refreshBackoffBase {
		t.Fatalf("backoff=(%s, cached=%v), want (%s, false)", wait, cached, 2*refreshBackoffBase)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expired wait should allow one request, got %d", got)
	}
	w, err := auth.OpenRefreshWait(path)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := parseRefreshWait(w.Bytes(), time.Now())
	if !ok || r.State != "wait" || r.Step != 120 {
		t.Fatalf("rewritten wait record=%+v ok=%v raw=%s", r, ok, w.Bytes())
	}
}

func TestRefreshSuccessClearsSharedWaitAndRecordsSucceededAt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u1.json")
	if err := os.WriteFile(path, []byte(refreshWaitFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"code":0,"data":{"accessToken":"new-at","refreshToken":"new-rt","expiresIn":3600}}`)
	}))
	defer srv.Close()

	a := loadRefreshWaitAuth(t, path)
	if err := refreshWaitClient(srv).RefreshToken(a); err != nil {
		t.Fatal(err)
	}
	w, err := auth.OpenRefreshWait(path)
	if err != nil {
		t.Fatal(err)
	}
	if w.Bytes() != nil {
		t.Fatalf("successful refresh left wait record: %s", w.Bytes())
	}
	if a.RefreshSucceededAtValue() <= 0 {
		t.Fatal("successful refresh did not record refresh_succeeded_at")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"refresh_succeeded_at"`) {
		t.Fatalf("auth file missing refresh_succeeded_at: %s", raw)
	}
}
