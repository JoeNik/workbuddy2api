package upstream

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"workbuddy2api/internal/auth"
)

func TestClassifySessionDeadPrecise(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   ErrKind
	}{
		{"invalid_grant 401", 401, `{"error":"invalid_grant","error_description":"refresh token invalid"}`, ErrSessionDead},
		{"invalid_grant case-insensitive", 401, `{"error":"Invalid_Grant"}`, ErrSessionDead},
		{"invalid_grant 400", 400, `{"error":"invalid_grant"}`, ErrSessionDead},
		{"12153 + invalid_grant", 401, `{"code":12153,"msg":"invalid_grant: refresh token revoked"}`, ErrSessionDead},
		{"revoked + 12153", 401, `{"code":12153,"msg":"refresh token revoked"}`, ErrSessionDead},
		{"revoked + 401 status", 401, `{"msg":"session revoked"}`, ErrSessionDead},
		{"offline session", 401, `{"code":12153,"msg":"Offline user session not found, rate limit"}`, ErrSessionDead},
		{"408 never dead", 408, `{"code":12153,"msg":"invalid_grant Offline user session not found"}`, ErrNone},

		// 以下均不得误判 sessionDead：
		{"bare 12153 on 401", 401, `{"code":12153,"msg":"request rejected"}`, ErrClient},
		{"bare 12153 with space on 401", 401, `{"code": 12153, "msg": "request rejected"}`, ErrClient},
		{"bare 12153 envelope on 200", 200, `{"code":12153,"msg":"token expired"}`, ErrNone},
		{"bare 12153 on 400", 400, `{"code":12153,"msg":"bad param 12153"}`, ErrClient},
		{"12153 digits inside larger id", 401, `{"msg":"trace id 991215300"}`, ErrClient},
		{"revoked without 401 or 12153", 403, `{"code":9999,"msg":"certificate revoked by policy"}`, ErrClient},
		{"bare html 401", 401, `<html><head><title>401 Authorization Required</title></head><body>401 Authorization Required</body></html>`, ErrClient},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Classify(tc.status, tc.body); got != tc.want {
				t.Errorf("Classify(%d, %s) = %v, want %v", tc.status, tc.body, got, tc.want)
			}
		})
	}
	// 429 + 裸 12153 属限流状态码语义，不能判 sessionDead。
	if got := Classify(429, `{"code":12153}`); got != ErrSoftRate {
		t.Errorf("429 bare 12153 = %v, want ErrSoftRate", got)
	}
}

func TestRefreshInvalidGrantReturnsSessionDeadError(t *testing.T) {
	c := testClient(func(r *http.Request) (*http.Response, error) {
		return jsonResp(401, `{"error":"invalid_grant","error_description":"refresh token revoked"}`), nil
	})
	a := &auth.Auth{UID: "u-ig", AccessToken: "at", RefreshToken: "rt-ig"}
	err := c.RefreshToken(a)
	if err == nil {
		t.Fatal("expected error")
	}
	var sd *SessionDeadError
	if !errors.As(err, &sd) {
		t.Fatalf("err type = %T (%v), want SessionDeadError", err, err)
	}
	if wait, _ := RefreshBackoff(err); wait != 0 {
		t.Errorf("sessionDead backoff = %s, want 0", wait)
	}
}

func TestDoJSONBusinessEnvelopeClassifiesFullBody(t *testing.T) {
	// env.Msg 只有 "token revoked"：仅靠 msg 看不到 body 里的 code=12153 上下文；
	// 传完整 body 后 revoked + 12153 才成立。
	c := testClient(func(r *http.Request) (*http.Response, error) {
		return jsonResp(200, `{"code":12153,"msg":"token revoked"}`), nil
	})
	a := &auth.Auth{UID: "u-env", AccessToken: "at", RefreshToken: "rt-env"}
	err := c.RefreshToken(a)
	var sd *SessionDeadError
	if !errors.As(err, &sd) {
		t.Fatalf("envelope code=12153 + revoked msg err = %v (%T), want SessionDeadError", err, err)
	}
}

func TestRefreshBare12153BacksOffWithSharedWait(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-bare12153.json")
	if err := os.WriteFile(path, []byte(refreshWaitFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":12153,"msg":"token temporarily unavailable"}`))
	}))
	defer srv.Close()

	err := refreshWaitClient(srv).RefreshToken(loadRefreshWaitAuth(t, path))
	if err == nil {
		t.Fatal("expected bare 12153 refresh failure")
	}
	var sd *SessionDeadError
	if errors.As(err, &sd) {
		t.Fatalf("bare 12153 wrapped as SessionDeadError: %v", err)
	}
	wait, cached := RefreshBackoff(err)
	if cached || wait != refreshBackoffBase {
		t.Fatalf("first bare 12153 backoff = (%s, cached=%v), want (%s, false)", wait, cached, refreshBackoffBase)
	}

	// 同进程第二次立即调用：直接命中退避，不再发上游请求。
	err2 := refreshWaitClient(srv).RefreshToken(loadRefreshWaitAuth(t, path))
	wait2, cached2 := RefreshBackoff(err2)
	if !cached2 || wait2 <= 0 {
		t.Fatalf("second bare 12153 backoff = (%s, cached=%v), want cached wait", wait2, cached2)
	}
	// 跨客户端（模拟另一进程）同样被共享等待记录挡住。
	err3 := refreshWaitClient(srv).RefreshToken(loadRefreshWaitAuth(t, path))
	if _, cached3 := RefreshBackoff(err3); !cached3 {
		t.Fatalf("cross-client bare 12153 not delayed by shared wait: %v", err3)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("bare 12153 upstream calls = %d, want 1 (backoff must suppress retries)", got)
	}
}

func TestRefreshHTML401NotSessionDeadNor12153Backoff(t *testing.T) {
	var calls atomic.Int32
	c := testClient(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return jsonResp(401, `<html><head><title>401 Authorization Required</title></head><body>openresty</body></html>`), nil
	})
	a := &auth.Auth{UID: "u-html", AccessToken: "at", RefreshToken: "rt-html"}
	err := c.RefreshToken(a)
	var ue *Error
	if !errors.As(err, &ue) || ue.Kind != ErrClient {
		t.Fatalf("HTML 401 err = %v, want *Error ErrClient", err)
	}
	var sd *SessionDeadError
	if errors.As(err, &sd) {
		t.Fatalf("HTML 401 wrapped as SessionDeadError: %v", err)
	}
	if wait, _ := RefreshBackoff(err); wait != 0 {
		t.Errorf("HTML 401 got 12153 backoff %s, want 0", wait)
	}
	_ = c.RefreshToken(a)
	if got := calls.Load(); got != 2 {
		t.Errorf("HTML 401 triggered cached retry suppression: calls=%d want 2", got)
	}
}
