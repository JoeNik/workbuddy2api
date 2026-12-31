// device_token_test.go X-Device-Token 注入 + 文件兜底读取单测。
package upstream

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

// TestDeviceTokenInjected_WhenSet auth.Auth.DeviceToken 非空时 chat/billing 请求均注入。
func TestDeviceTokenInjected_WhenSet(t *testing.T) {
	a := &auth.Auth{AccessToken: "at", UID: "u1", DeviceToken: "tok-from-auth"}
	// 用 server 端验证而非 RoundTripper 捕获：更贴近真实注入路径。
	for _, tc := range []struct {
		name     string
		apply    func(c *Client, req *http.Request)
		wantPath string
	}{
		{"chat", func(c *Client, req *http.Request) { c.ChatHeaders(req, a, "", ChatMeta{}) }, "/v2/chat/completions"},
		{"billing", func(c *Client, req *http.Request) { c.BillingHeaders(req, a) }, "/v2/report"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.Header.Get("X-Device-Token")
				w.WriteHeader(200)
				_, _ = w.Write([]byte(`{"code":0}`))
			}))
			defer srv.Close()
			c := &Client{
				CNIdentity:    "desktop", // X-Device-Token 注入属桌面档契约（CLI 档豁免）
				HTTP:          srv.Client(),
				ChatHTTP:      srv.Client(),
				ChatBaseCN:    srv.URL,
				BillingBaseCN: srv.URL,
			}
			req, _ := http.NewRequest(http.MethodPost, srv.URL+tc.wantPath, nil)
			tc.apply(c, req)
			resp, err := c.HTTP.Do(req)
			if err != nil {
				t.Fatalf("do: %v", err)
			}
			resp.Body.Close()
			if got != "tok-from-auth" {
				t.Errorf("X-Device-Token = %q want %q", got, "tok-from-auth")
			}
		})
	}
}

// TestDeviceTokenInjectedOnCommonRPC 设备令牌必须覆盖 RPC/REST 共享路径：
// refresh、/v3/config、模型探测、report/busy 等全部走 CommonHeaders；缺头会触发 401/12153。
// 注入时同时剥离 X-Machine-ID / X-Session-ID（客户端从不发这两个头）。
func TestDeviceTokenInjectedOnCommonRPC(t *testing.T) {
	a := &auth.Auth{AccessToken: "at", UID: "u1", DeviceToken: "v3:test-token"}
	c := &Client{CNIdentity: "desktop"}
	for _, tc := range []struct {
		name  string
		apply func(*http.Request)
	}{
		{"common", func(req *http.Request) { c.CommonHeaders(req, a) }},
		{"refresh", func(req *http.Request) { c.RefreshHeaders(req, a) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodPost, "https://example.invalid/", nil)
			req.Header.Set("X-Machine-ID", "machine")
			req.Header.Set("X-Session-ID", "session")
			tc.apply(req)
			if got := req.Header.Get("X-Device-Token"); got != "v3:test-token" {
				t.Errorf("X-Device-Token = %q want %q", got, "v3:test-token")
			}
			if got := req.Header.Get("X-Machine-ID"); got != "" {
				t.Errorf("X-Machine-ID = %q want empty", got)
			}
			if got := req.Header.Get("X-Session-ID"); got != "" {
				t.Errorf("X-Session-ID = %q want empty", got)
			}
		})
	}
}

// TestDeviceTokenFileAcceptsLargeJSONToken 真实 token 约 1.2KB（新版可达 20-30KB），
// 文件可能是裸 token 或 {"token":"..."} 封装；超过旧的 1KB 上限必须仍可读取。
func TestDeviceTokenFileAcceptsLargeJSONToken(t *testing.T) {
	dir := t.TempDir()
	tok := "v3:" + strings.Repeat("a", 1200)
	cases := []struct {
		name string
		raw  []byte
	}{
		{"bare", []byte(tok + "\n")},
		{"json", func() []byte {
			b, _ := json.Marshal(map[string]string{"token": tok})
			return b
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fp := filepath.Join(dir, tc.name+".json")
			if err := os.WriteFile(fp, tc.raw, 0o600); err != nil {
				t.Fatalf("write file: %v", err)
			}
			save := resetDeviceTokenFileCache(fp)
			defer save()
			c := &Client{DeviceTokenFile: fp}
			if got := c.resolveDeviceToken(&auth.Auth{}); got != tok {
				t.Errorf("resolveDeviceToken() len=%d want %d", len(got), len(tok))
			}
		})
	}
}

// TestDeviceTokenFileRejectsInvalidCharacters 文件内容必须是无空白/控制字符的可见 ASCII；
// 带控制字符或内部空格的脏数据不得注入请求头。
func TestDeviceTokenFileRejectsInvalidToken(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"control", "v3:abc\x01def"},
		{"inner_space", "v3:abc def"},
		{"empty_json", `{"token":""}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fp := filepath.Join(dir, tc.name)
			if err := os.WriteFile(fp, []byte(tc.raw), 0o600); err != nil {
				t.Fatalf("write file: %v", err)
			}
			save := resetDeviceTokenFileCache(fp)
			defer save()
			c := &Client{DeviceTokenFile: fp}
			if got := c.resolveDeviceToken(&auth.Auth{}); got != "" {
				t.Errorf("resolveDeviceToken() = %q want empty", got)
			}
		})
	}
}

// TestApplyDeviceTokenEnv CLI 工具（signin/credit/activity）复用同一环境变量入口。
func TestApplyDeviceTokenEnv(t *testing.T) {
	t.Setenv("WB2A_DEVICE_TOKEN", "env-token")
	t.Setenv("WB2A_DEVICE_TOKEN_FILE", "/tmp/env-token-file")
	c := &Client{}
	c.ApplyDeviceTokenEnv()
	if c.DeviceToken != "env-token" {
		t.Errorf("DeviceToken = %q want env-token", c.DeviceToken)
	}
	if c.DeviceTokenFile != "/tmp/env-token-file" {
		t.Errorf("DeviceTokenFile = %q want /tmp/env-token-file", c.DeviceTokenFile)
	}
	// 已显式配置的值不被环境变量覆盖。
	c2 := &Client{DeviceToken: "cfg", DeviceTokenFile: "/cfg/file"}
	c2.ApplyDeviceTokenEnv()
	if c2.DeviceToken != "cfg" || c2.DeviceTokenFile != "/cfg/file" {
		t.Errorf("explicit config overwritten: %+v", c2)
	}
}

// TestDeviceTokenNotInjected_WhenEmpty 所有来源皆空时不注入该头。
func TestDeviceTokenNotInjected_WhenEmpty(t *testing.T) {
	a := &auth.Auth{AccessToken: "at", UID: "u1"} // DeviceToken 空
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-Device-Token")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer srv.Close()
	c := &Client{
		HTTP:          srv.Client(),
		ChatHTTP:      srv.Client(),
		ChatBaseCN:    srv.URL,
		BillingBaseCN: srv.URL,
		// DeviceToken / DeviceTokenFile 皆空
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v2/chat/completions", nil)
	c.ChatHeaders(req, a, "", ChatMeta{})
	resp, err := c.HTTP.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	resp.Body.Close()
	if got != "" {
		t.Errorf("X-Device-Token = %q want empty (not injected)", got)
	}
}

// TestDeviceTokenFromConfigOrFile_Overrides 优先级：auth > config > 文件。
// auth 有值时覆盖 config；auth 空时 config 兜底；auth 与 config 皆空时读文件。
func TestDeviceTokenFromConfigOrFile_Overrides(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "device_token")
	if err := os.WriteFile(fp, []byte("tok-from-file\n"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	cases := []struct {
		name string
		auth string
		cfg  string
		want string
	}{
		{"auth_over_config", "tok-auth", "tok-config", "tok-auth"},
		{"config_when_auth_empty", "", "tok-config", "tok-config"},
		{"file_when_auth_and_config_empty", "", "", "tok-from-file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 每个用例用独立缓存：device token 文件缓存 5 分钟，case 间会串扰。
			save := resetDeviceTokenFileCache(fp)
			defer save()
			a := &auth.Auth{AccessToken: "at", UID: "u1", DeviceToken: tc.auth}
			var got string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.Header.Get("X-Device-Token")
				w.WriteHeader(200)
				_, _ = w.Write([]byte(`{"code":0}`))
			}))
			defer srv.Close()
			c := &Client{
				CNIdentity:      "desktop",
				HTTP:            srv.Client(),
				ChatHTTP:        srv.Client(),
				ChatBaseCN:      srv.URL,
				BillingBaseCN:   srv.URL,
				DeviceToken:     tc.cfg,
				DeviceTokenFile: fp,
			}
			req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v2/chat/completions", nil)
			c.ChatHeaders(req, a, "", ChatMeta{})
			resp, err := c.HTTP.Do(req)
			if err != nil {
				t.Fatalf("do: %v", err)
			}
			resp.Body.Close()
			if got != tc.want {
				t.Errorf("X-Device-Token = %q want %q", got, tc.want)
			}
		})
	}
}

// TestDeviceTokenFileTooLarge 文件超过 64KiB 上限时忽略不注入。
func TestDeviceTokenFileTooLarge(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "device_token")
	if err := os.WriteFile(fp, []byte(strings.Repeat("x", deviceTokenFileMaxLen+1)), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	save := resetDeviceTokenFileCache(fp)
	defer save()
	a := &auth.Auth{AccessToken: "at", UID: "u1"}
	c := &Client{DeviceTokenFile: fp}
	if tok := c.resolveDeviceToken(a); tok != "" {
		t.Errorf("resolveDeviceToken() = %q want empty (file too large)", tok)
	}
}

// resetDeviceTokenFileCache 替换全局 device token 文件缓存并返回恢复函数。
// 文件缓存 1 分钟 TTL，测试间需清空避免串扰。
func resetDeviceTokenFileCache(path string) (restore func()) {
	dtFileCache.mu.Lock()
	origPath := dtFileCache.path
	origTok := dtFileCache.token
	origRead := dtFileCache.readAt
	origErr := dtFileCache.lastErr
	dtFileCache.path = path
	dtFileCache.token = ""
	dtFileCache.readAt = time.Time{}
	dtFileCache.lastErr = nil
	dtFileCache.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			dtFileCache.mu.Lock()
			dtFileCache.path = origPath
			dtFileCache.token = origTok
			dtFileCache.readAt = origRead
			dtFileCache.lastErr = origErr
			dtFileCache.mu.Unlock()
		})
	}
}
