package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

var loginHex32Re = regexp.MustCompile(`^[0-9a-f]{32}$`)
var uuidV4Re = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type capturedReq struct {
	method string
	path   string
	query  url.Values
	header http.Header
	body   string
}

func newCLILoginServer(t *testing.T, tokDomain string) (*httptest.Server, func() []capturedReq) {
	t.Helper()
	var mu sync.Mutex
	var reqs []capturedReq
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		reqs = append(reqs, capturedReq{
			method: r.Method, path: r.URL.Path, query: r.URL.Query(),
			header: r.Header.Clone(), body: string(raw),
		})
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v2/plugin/auth/state":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0, "data": map[string]any{
					"state": "st-cli-1", "authUrl": "https://example.test/auth?state=st-cli-1",
				},
			})
		case r.URL.Path == "/v2/plugin/login/account":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0, "data": map[string]any{"uid": "u-cli", "nickname": "n"},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0, "data": map[string]any{
					"accessToken": "at-cli-1", "refreshToken": "rt-cli-1",
					"expiresIn": 3600, "domain": tokDomain,
				},
			})
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []capturedReq {
		mu.Lock()
		defer mu.Unlock()
		out := make([]capturedReq, len(reqs))
		copy(out, reqs)
		return out
	}
}

func runCNLoginFlow(t *testing.T, srv *httptest.Server) {
	t.Helper()
	statePath := filepath.Join(t.TempDir(), "state.json")
	var urlOut, pollOut bytes.Buffer
	runURL(srv.URL, originRefererCN, realmCN, statePath, srv.Client(), &urlOut)
	runPoll(srv.URL, originRefererCN, realmCN, statePath, srv.Client(), &pollOut)
}

func TestLoginCNDefaultUsesCLI21913Identity(t *testing.T) {
	t.Setenv("WB2A_CN_IDENTITY", "")
	t.Setenv("CODEBUDDY_DEVICE_ID", "cli-device-0001")
	t.Setenv("WORKBUDDY_DEVICE_ID", "")
	// 即使配置了设备令牌，Linux CLI 档也不得发 X-Device-Token。
	t.Setenv("CODEBUDDY_LOGIN_DEVICE_TOKEN", "v3:must-not-be-sent")

	srv, snapshot := newCLILoginServer(t, "copilot.tencent.com")
	runCNLoginFlow(t, srv)

	reqs := snapshot()
	if len(reqs) != 3 {
		t.Fatalf("captured %d requests, want 3 (state/token/account)", len(reqs))
	}
	baseURL, _ := url.Parse(srv.URL)
	stateReq, tokReq, acctReq := reqs[0], reqs[1], reqs[2]

	if stateReq.method != http.MethodPost || stateReq.path != "/v2/plugin/auth/state" ||
		stateReq.query.Get("platform") != "CLI" {
		t.Errorf("state request = %s %s?%s", stateReq.method, stateReq.path, stateReq.query.Encode())
	}
	if strings.TrimSpace(stateReq.body) != "{}" {
		t.Errorf("state body = %q, want {}", stateReq.body)
	}

	seenReqID := map[string]bool{}
	for i, cr := range reqs {
		name := []string{"state", "token", "account"}[i]
		for hdr, want := range map[string]string{
			"User-Agent":        "CLI/2.191.3 CodeBuddy/2.191.3",
			"X-Client-Version":  "2.191.3",
			"X-Client-Platform": "linux",
			"X-Client-Product":  "CodeBuddy",
			"X-Product":         "SaaS",
		} {
			if got := cr.header.Get(hdr); got != want {
				t.Errorf("%s %s = %q, want %q", name, hdr, got, want)
			}
		}
		rid := cr.header.Get("X-Request-ID")
		if !loginHex32Re.MatchString(rid) {
			t.Errorf("%s X-Request-ID = %q, want 32 hex", name, rid)
		} else if seenReqID[rid] {
			t.Errorf("%s X-Request-ID duplicated across requests: %q", name, rid)
		}
		seenReqID[rid] = true

		for _, h := range []string{
			"Origin", "Referer", "X-Requested-With", "X-Device-Token",
			"X-Machine-ID", "X-Session-ID",
		} {
			if got := cr.header.Get(h); got != "" {
				t.Errorf("%s forbidden %s = %q, want empty", name, h, got)
			}
		}
	}

	// state：带设备三头 + 4 个 X-No-* + X-Domain。
	for hdr, want := range map[string]string{
		"X-Domain":             baseURL.Host,
		"X-Device-Id":          "cli-device-0001",
		"X-Channel-Device-Id":  "cli-device-0001",
		"X-No-Authorization":   "true",
		"X-No-User-Id":         "true",
		"X-No-Enterprise-Id":   "true",
		"X-No-Department-Info": "true",
	} {
		if got := stateReq.header.Get(hdr); got != want {
			t.Errorf("state %s = %q, want %q", hdr, got, want)
		}
	}
	if stateReq.header.Get("X-Device-Name") == "" {
		t.Errorf("state X-Device-Name empty")
	}

	// token 轮询：4 个 X-No-*，不带设备三头 / X-Domain / Authorization。
	for _, h := range []string{"X-No-Authorization", "X-No-User-Id", "X-No-Enterprise-Id", "X-No-Department-Info"} {
		if got := tokReq.header.Get(h); got != "true" {
			t.Errorf("token %s = %q, want true", h, got)
		}
	}
	for _, h := range []string{"X-Device-Id", "X-Channel-Device-Id", "X-Device-Name", "Authorization"} {
		if got := tokReq.header.Get(h); got != "" {
			t.Errorf("token %s = %q, want empty", h, got)
		}
	}
	if !strings.Contains(tokReq.query.Get("state"), "st-cli-1") {
		t.Errorf("token query state = %q", tokReq.query.Get("state"))
	}

	// account：Bearer + X-Domain + 3 个 X-No-*（无 X-No-Authorization，无设备三头）。
	for hdr, want := range map[string]string{
		"Authorization":        "Bearer at-cli-1",
		"X-Domain":             "copilot.tencent.com",
		"X-No-User-Id":         "true",
		"X-No-Enterprise-Id":   "true",
		"X-No-Department-Info": "true",
	} {
		if got := acctReq.header.Get(hdr); got != want {
			t.Errorf("account %s = %q, want %q", hdr, got, want)
		}
	}
	for _, h := range []string{
		"X-No-Authorization", "X-Device-Id", "X-Channel-Device-Id", "X-Device-Name",
	} {
		if got := acctReq.header.Get(h); got != "" {
			t.Errorf("account %s = %q, want empty", h, got)
		}
	}
}

func TestLoginCNCLIAccountDomainFallsBackToBaseHost(t *testing.T) {
	t.Setenv("WB2A_CN_IDENTITY", "cli")
	t.Setenv("CODEBUDDY_DEVICE_ID", "cli-device-0002")
	t.Setenv("CODEBUDDY_LOGIN_DEVICE_TOKEN", "")

	srv, snapshot := newCLILoginServer(t, "")
	runCNLoginFlow(t, srv)
	baseURL, _ := url.Parse(srv.URL)
	reqs := snapshot()
	if len(reqs) != 3 {
		t.Fatalf("got %d requests", len(reqs))
	}
	if got := reqs[2].header.Get("X-Domain"); got != baseURL.Host {
		t.Errorf("account fallback X-Domain = %q, want %q", got, baseURL.Host)
	}
}

func TestLoginDeviceTokenSkippedInCLIMode(t *testing.T) {
	t.Setenv("CODEBUDDY_LOGIN_DEVICE_TOKEN", "v3:login-test-token")
	t.Setenv("WB2A_CN_IDENTITY", "")
	if got := loginDeviceToken(realmCN); got != "" {
		t.Errorf("CLI loginDeviceToken(cn) = %q, want empty", got)
	}
	if got := loginDeviceToken(realmGlobal); got != "" {
		t.Errorf("loginDeviceToken(global) = %q, want empty", got)
	}
	t.Setenv("WB2A_CN_IDENTITY", "desktop")
	if got := loginDeviceToken(realmCN); got != "v3:login-test-token" {
		t.Errorf("desktop loginDeviceToken(cn) = %q", got)
	}
}

func TestStableCLIDeviceIDEnvAndPersistence(t *testing.T) {
	// env 合法值优先，不读盘。
	tmpHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpHome, "xdg"))
	t.Setenv("HOME", tmpHome)
	t.Setenv("AppData", filepath.Join(tmpHome, "appdata"))
	t.Setenv("WORKBUDDY_DEVICE_ID", "")
	t.Setenv("CODEBUDDY_DEVICE_ID", "my-stable-dev-01")
	if got := cliStableDeviceID(); got != "my-stable-dev-01" {
		t.Errorf("env device id = %q", got)
	}

	// env 非法时回落到持久化 UUID v4，第二次读取同一值。
	t.Setenv("CODEBUDDY_DEVICE_ID", "bad")
	first := cliStableDeviceID()
	second := cliStableDeviceID()
	if !uuidV4Re.MatchString(first) {
		t.Fatalf("persisted device id %q is not UUID v4", first)
	}
	if second != first {
		t.Errorf("device id not stable across calls: %q vs %q", first, second)
	}
}
