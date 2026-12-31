package upstream

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"workbuddy2api/internal/auth"
)

const cnCLIUA = "CLI/2.191.3 CodeBuddy/2.191.3"

func TestCNCLIChatHeadersDefault(t *testing.T) {
	t.Setenv("WB2A_CN_IDENTITY", "")
	c := &Client{DeviceToken: "cfg-device-token"}
	a := &auth.Auth{
		AccessToken: "at", RefreshToken: "rt", UID: "u1",
		DeviceToken: "auth-device-token",
	}
	req := mustRequest(t)
	// 预塞桌面/浏览器/链路杂头，验证 CLI 档主动剥离而不是漏删。
	for _, h := range []string{
		"X-Device-Token", "X-CodeBuddy-Request", "X-Requested-With", "baggage",
		"X-Trace-ID", "X-B3-TraceId", "X-B3-SpanId", "X-B3-ParentSpanId", "X-B3-Sampled",
		"b3", "traceparent", "acp-connection-id", "Origin", "Referer", "Accept-Language",
		"X-Machine-ID", "X-Session-ID", "X-Refresh-Token",
	} {
		req.Header.Set(h, "stale")
	}
	meta := ChatMeta{ConversationRequestID: "0123456789abcdef0123456789abcdef"}
	c.ChatHeaders(req, a, "", meta)

	for hdr, want := range map[string]string{
		"User-Agent":                  cnCLIUA,
		"X-Client-Version":            "2.191.3",
		"X-Client-Platform":           "linux",
		"X-Client-Product":            "CodeBuddy",
		"X-Product":                   "SaaS",
		"Accept":                      "application/json",
		"Content-Type":                "application/json",
		"Authorization":               "Bearer at",
		"X-User-Id":                   "u1",
		"X-Domain":                    "copilot.tencent.com",
		"X-Private-Data":              "false",
		"X-IDE-Type":                  "CLI",
		"X-IDE-Name":                  "CLI",
		"X-IDE-Version":               "2.191.3",
		"X-Agent-Core":                "agent-cli",
		"X-Feature-Module":            "cli_local",
		"X-Agent-Runtime":             "other",
		"X-Agent-Intent":              "craft",
		"X-Agent-Type":                "main",
		"X-Agent-Purpose":             "conversation",
		"X-Stainless-OS":              "Linux",
		"X-Stainless-Arch":            "x64",
		"X-Stainless-Runtime":         "node",
		"X-Stainless-Runtime-Version": "v24.21.0",
		"X-Stainless-Package-Version": "6.25.0",
		"X-Stainless-Lang":            "js",
		"X-Stainless-Retry-Count":     "0",
		"X-Conversation-Request-ID":   "0123456789abcdef0123456789abcdef",
	} {
		if got := req.Header.Get(hdr); got != want {
			t.Errorf("%s = %q, want %q", hdr, got, want)
		}
	}
	if got := req.Header.Get("X-Root-Request-ID"); got != req.Header.Get("X-Conversation-Request-ID") {
		t.Errorf("X-Root-Request-ID = %q, want == X-Conversation-Request-ID", got)
	}
	msgID := req.Header.Get("X-Conversation-Message-ID")
	if !hex32Re.MatchString(msgID) || req.Header.Get("X-Request-ID") != msgID {
		t.Errorf("message/request id = %q / %q, want equal 32 hex", msgID, req.Header.Get("X-Request-ID"))
	}
	if conv := req.Header.Get("X-Conversation-ID"); !uuidV7Re.MatchString(conv) {
		t.Errorf("X-Conversation-ID = %q, want UUID v7", conv)
	}
	for _, h := range []string{
		"X-Device-Token", "X-CodeBuddy-Request", "X-Requested-With", "baggage",
		"X-Trace-ID", "X-B3-TraceId", "X-B3-SpanId", "X-B3-ParentSpanId", "X-B3-Sampled",
		"b3", "traceparent", "acp-connection-id", "Origin", "Referer", "Accept-Language",
		"X-Machine-ID", "X-Session-ID", "X-Refresh-Token",
		"X-No-Enterprise-Id", "X-No-Department-Info", "X-Enterprise-Id",
	} {
		if got := req.Header.Get(h); got != "" {
			t.Errorf("forbidden header %s = %q, want empty", h, got)
		}
	}
}

func TestCNCLIChatEnterpriseAndDomain(t *testing.T) {
	c := &Client{}
	a := &auth.Auth{
		AccessToken: "at", UID: "u1", EnterpriseID: "ent-1",
		Domain: "custom.copilot.tencent.com",
	}
	req := mustRequest(t)
	c.ChatHeaders(req, a, "", ChatMeta{})
	if got := req.Header.Get("X-Domain"); got != "custom.copilot.tencent.com" {
		t.Errorf("X-Domain = %q, want account domain", got)
	}
	if got := req.Header.Get("X-Private-Data"); got != "true" {
		t.Errorf("enterprise X-Private-Data = %q, want true", got)
	}
	if got := req.Header.Get("X-Enterprise-Id"); got != "ent-1" {
		t.Errorf("X-Enterprise-Id = %q, want ent-1", got)
	}
}

func TestCNCLIUAPathsOverrideAndDesktopFallback(t *testing.T) {
	t.Setenv("WB2A_CN_IDENTITY", "")
	cn := &auth.Auth{AccessToken: "at", RefreshToken: "rt", UID: "u1", DeviceToken: "tok-dev"}

	c := &Client{DeviceToken: "tok-cfg"}
	if got := c.userAgent(cn); got != cnCLIUA {
		t.Errorf("default chat UA = %q, want %q", got, cnCLIUA)
	}
	if got := c.rpcUAFor(cn); got != cnCLIUA {
		t.Errorf("default RPC UA = %q, want %q", got, cnCLIUA)
	}
	if got := c.v3ProbeUA(cn); got != cnCLIUA {
		t.Errorf("default v3 probe UA = %q, want %q", got, cnCLIUA)
	}
	common := mustRequest(t)
	c.CommonHeaders(common, cn)
	if got := common.Header.Get("User-Agent"); got != cnCLIUA {
		t.Errorf("CommonHeaders UA = %q, want %q", got, cnCLIUA)
	}
	for hdr, want := range map[string]string{
		"X-Client-Version": "2.191.3", "X-Client-Platform": "linux", "X-Client-Product": "CodeBuddy",
	} {
		if got := common.Header.Get(hdr); got != want {
			t.Errorf("CommonHeaders %s = %q, want %q", hdr, got, want)
		}
	}
	if got := common.Header.Get("X-Device-Token"); got != "" {
		t.Errorf("CommonHeaders X-Device-Token = %q, want empty in CLI mode", got)
	}

	// 显式 UserAgent 覆盖仍最高优先（全路径）。
	custom := &Client{UserAgent: "CustomUA/1.0", DeviceToken: "tok-cfg"}
	if got := custom.userAgent(cn); got != "CustomUA/1.0" {
		t.Errorf("override userAgent = %q", got)
	}
	if got := custom.rpcUAFor(cn); got != "CustomUA/1.0" {
		t.Errorf("override rpcUAFor = %q", got)
	}
	if got := custom.v3ProbeUA(cn); got != "CustomUA/1.0" {
		t.Errorf("override v3ProbeUA = %q", got)
	}
	cr := mustRequest(t)
	custom.RefreshHeaders(cr, cn)
	if got := cr.Header.Get("User-Agent"); got != "CustomUA/1.0" {
		t.Errorf("override RefreshHeaders UA = %q", got)
	}

	// desktop 回退档：恢复原桌面 UA / X-Domain / X-Device-Token。
	dsk := &Client{CNIdentity: "desktop", DeviceToken: "tok-cfg"}
	if got := dsk.userAgent(cn); got != defaultUAString {
		t.Errorf("desktop chat UA = %q, want %q", got, defaultUAString)
	}
	if got := dsk.v3ProbeUA(cn); got != "WorkBuddy/5.9.3 CLI/2.165.0" {
		t.Errorf("desktop v3 UA = %q", got)
	}
	dr := mustRequest(t)
	dsk.ChatHeaders(dr, &auth.Auth{AccessToken: "at", UID: "u1"}, "", ChatMeta{})
	if got := dr.Header.Get("X-Domain"); got != "www.workbuddy.cn" {
		t.Errorf("desktop X-Domain = %q, want www.workbuddy.cn", got)
	}
	dt := mustRequest(t)
	dsk.CommonHeaders(dt, cn)
	if got := dt.Header.Get("X-Device-Token"); got != "tok-dev" {
		t.Errorf("desktop CommonHeaders X-Device-Token = %q, want auth-level tok-dev", got)
	}

	// env 开关：未显式设置 Client.CNIdentity 时读 WB2A_CN_IDENTITY。
	t.Setenv("WB2A_CN_IDENTITY", "DESKTOP")
	envDsk := &Client{}
	if got := envDsk.userAgent(cn); got != defaultUAString {
		t.Errorf("env desktop chat UA = %q, want %q", got, defaultUAString)
	}
	// Client 显式字段优先于 env。
	explicitCLI := &Client{CNIdentity: "cli"}
	if got := explicitCLI.userAgent(cn); got != cnCLIUA {
		t.Errorf("explicit cli field vs env = %q, want %q", got, cnCLIUA)
	}
	t.Setenv("WB2A_CN_IDENTITY", "cli")
	if got := envDsk.userAgent(cn); got != cnCLIUA {
		t.Errorf("env cli chat UA = %q, want %q", got, cnCLIUA)
	}

	// global 账号不受 CNIdentity 影响（即使设成 desktop 或 cli）。
	t.Setenv("WB2A_CN_IDENTITY", "")
	gl := &auth.Auth{AccessToken: "at", UID: "g1", Domain: "www.workbuddy.ai"}
	for _, id := range []string{"cli", "desktop", ""} {
		gc := &Client{CNIdentity: id}
		gr := mustRequest(t)
		gc.ChatHeaders(gr, gl, "", ChatMeta{})
		if got := gr.Header.Get("User-Agent"); got != globalChatUAString {
			t.Errorf("global CNIdentity=%q chat UA = %q, want %q", id, got, globalChatUAString)
		}
		if got := gr.Header.Get("X-IDE-Type"); got != "WorkBuddy" {
			t.Errorf("global CNIdentity=%q X-IDE-Type = %q, want WorkBuddy", id, got)
		}
	}
}

func TestCNCLIRefreshHeaders(t *testing.T) {
	t.Setenv("WB2A_CN_IDENTITY", "")
	c := &Client{DeviceToken: "tok-cfg"}
	a := &auth.Auth{
		AccessToken: "old-at", RefreshToken: "rt", UID: "u1",
		EnterpriseID: "ent-9", DeviceToken: "tok-auth",
	}
	req := mustRequest(t)
	req.Header.Set("X-Device-Token", "preexisting")
	c.RefreshHeaders(req, a)

	for hdr, want := range map[string]string{
		"User-Agent":            cnCLIUA,
		"X-Client-Version":      "2.191.3",
		"X-Client-Platform":     "linux",
		"X-Client-Product":      "CodeBuddy",
		"X-Product":             "SaaS",
		"X-Refresh-Token":       "rt",
		"X-Auth-Refresh-Source": "plugin",
		"X-Domain":              "copilot.tencent.com",
		"X-Enterprise-Id":       "ent-9",
		"X-Tenant-Id":           "ent-9",
	} {
		if got := req.Header.Get(hdr); got != want {
			t.Errorf("CLI refresh %s = %q, want %q", hdr, got, want)
		}
	}
	if id := req.Header.Get("X-Request-ID"); !hex32Re.MatchString(id) {
		t.Errorf("CLI refresh X-Request-ID = %q, want 32 hex", id)
	}
	for _, h := range []string{
		"X-Device-Token", "X-CodeBuddy-Request", "X-Requested-With", "Origin", "Referer",
		"Authorization", "X-User-Id", "baggage", "X-Trace-ID",
	} {
		if got := req.Header.Get(h); got != "" {
			t.Errorf("CLI refresh forbidden %s = %q, want empty", h, got)
		}
	}

	// 无 enterprise 时不带企业头；账号 domain 优先。
	req2 := mustRequest(t)
	c.RefreshHeaders(req2, &auth.Auth{AccessToken: "at", RefreshToken: "rt", Domain: "d.copilot.tencent.com"})
	if got := req2.Header.Get("X-Domain"); got != "d.copilot.tencent.com" {
		t.Errorf("CLI refresh custom X-Domain = %q", got)
	}
	if got := req2.Header.Get("X-Enterprise-Id"); got != "" {
		t.Errorf("CLI refresh personal X-Enterprise-Id = %q, want empty", got)
	}
}

func TestCNCLIBillingOmitsDeviceToken(t *testing.T) {
	c := &Client{DeviceToken: "cfg-tok"}
	a := &auth.Auth{AccessToken: "at", UID: "u1", DeviceToken: "auth-tok"}
	req := mustRequest(t)
	c.BillingHeaders(req, a)
	if got := req.Header.Get("X-Device-Token"); got != "" {
		t.Errorf("CLI billing X-Device-Token = %q, want empty", got)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer at" {
		t.Errorf("CLI billing Authorization = %q", got)
	}

	dsk := &Client{CNIdentity: "desktop", DeviceToken: "cfg-tok"}
	req2 := mustRequest(t)
	dsk.BillingHeaders(req2, a)
	if got := req2.Header.Get("X-Device-Token"); got != "auth-tok" {
		t.Errorf("desktop billing X-Device-Token = %q, want auth-tok", got)
	}
}

func TestCNCLIRefreshSendsJSONObjectBody(t *testing.T) {
	c := testClient(func(r *http.Request) (*http.Response, error) {
		if !strings.HasSuffix(r.URL.Path, "/refresh") {
			return nil, errors.New("unexpected path " + r.URL.Path)
		}
		raw, _ := io.ReadAll(r.Body)
		if strings.TrimSpace(string(raw)) != "{}" {
			t.Errorf("refresh body = %q, want {}", string(raw))
		}
		if r.Header.Get("User-Agent") != cnCLIUA || r.Header.Get("X-Client-Platform") != "linux" {
			t.Errorf("refresh UA/client headers mismatch: UA=%q platform=%q",
				r.Header.Get("User-Agent"), r.Header.Get("X-Client-Platform"))
		}
		if r.Header.Get("X-Device-Token") != "" {
			t.Errorf("refresh sent X-Device-Token")
		}
		if r.Header.Get("X-Refresh-Token") != "oldrt" {
			t.Errorf("refresh X-Refresh-Token = %q", r.Header.Get("X-Refresh-Token"))
		}
		return jsonResp(200, `{"code":0,"data":{"accessToken":"newat","refreshToken":"newrt","expiresIn":3600}}`), nil
	})
	a := &auth.Auth{AccessToken: "at", RefreshToken: "oldrt"}
	if err := c.RefreshToken(a); err != nil {
		t.Fatalf("RefreshToken: %v", err)
	}
}
