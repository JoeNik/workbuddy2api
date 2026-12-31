package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// CN 登录 Linux CLI 2.191.3 身份常量（与 internal/upstream 的 CN CLI 档逐字一致，
// 对齐官方 npm @tencent-ai/codebuddy-code@2.191.3 ExternalLinkAuthenticationProvider）。
const (
	loginCLIUA      = "CLI/2.191.3 CodeBuddy/2.191.3"
	loginCLIVersion = "2.191.3"
)

// cnLoginUseCLI 国内版默认用官方 Linux CLI 2.191.3 登录身份；WB2A_CN_IDENTITY=desktop 回退旧头族。
func cnLoginUseCLI(realm string) bool {
	if realm == realmGlobal {
		return false
	}
	return !strings.EqualFold(strings.TrimSpace(os.Getenv("WB2A_CN_IDENTITY")), "desktop")
}

// loginEndpointHeaders 按端点角色（state / token / account）与身份档返回请求头构造函数。
func loginEndpointHeaders(kind, base, origin, realm, accessToken, tokDomain string) func(*http.Request) {
	if cnLoginUseCLI(realm) {
		return cliLoginHeaders(kind, base, tokDomain, accessToken)
	}
	// desktop / global：保留原有 commonHeaders + loginHeaders 行为。
	headers := loginHeaders(origin, realm)
	if kind != "account" {
		return headers
	}
	return func(r *http.Request) {
		headers(r)
		r.Header.Set("Authorization", "Bearer "+accessToken)
	}
}

// cliLoginHeaders 对齐官方 2.191.3 各登录端点的精确头集合：
//   - 公共：UA、X-Client-* 三头、X-Product: SaaS、每次请求独立的 32 hex X-Request-ID，
//     无 Origin/Referer/X-Requested-With（node axios 无浏览器语义），无 X-Device-Token；
//   - state：X-Domain + 设备三头（X-Device-Id / X-Channel-Device-Id / X-Device-Name）+ 4 个 X-No-*；
//     （官方 injectDeviceReportHeaders 只在 auth/state 等少数路径注入设备三头，其余路径显式删除）
//   - token：4 个 X-No-*，不带设备三头、X-Domain、Authorization；
//   - account：Authorization Bearer + X-Domain（tokDomain 优先）+ 3 个 X-No-*（不含 X-No-Authorization）。
func cliLoginHeaders(kind, base, tokDomain, accessToken string) func(*http.Request) {
	baseAuthority := authorityOfBase(base)
	devName := encodeLoginDeviceName()
	return func(req *http.Request) {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/plain, */*")
		req.Header.Set("User-Agent", loginCLIUA)
		req.Header.Set("X-Client-Version", loginCLIVersion)
		req.Header.Set("X-Client-Platform", "linux")
		req.Header.Set("X-Client-Product", "CodeBuddy")
		req.Header.Set("X-Product", "SaaS")
		req.Header.Set("X-Request-ID", randomLoginHex32())

		switch kind {
		case "state":
			req.Header.Set("X-Domain", baseAuthority)
			devID := cliStableDeviceID()
			req.Header.Set("X-Device-Id", devID)
			req.Header.Set("X-Channel-Device-Id", devID)
			if devName != "" {
				req.Header.Set("X-Device-Name", devName)
			}
			setNoAuthSentinels(req.Header, true)
		case "token":
			setNoAuthSentinels(req.Header, true)
		case "account":
			domain := strings.TrimSpace(tokDomain)
			if domain == "" {
				domain = baseAuthority
			}
			req.Header.Set("X-Domain", domain)
			if accessToken != "" {
				req.Header.Set("Authorization", "Bearer "+accessToken)
			}
			setNoAuthSentinels(req.Header, false)
		}
	}
}

func setNoAuthSentinels(h http.Header, includeAuthorization bool) {
	if includeAuthorization {
		h.Set("X-No-Authorization", "true")
	}
	h.Set("X-No-User-Id", "true")
	h.Set("X-No-Enterprise-Id", "true")
	h.Set("X-No-Department-Info", "true")
}

func authorityOfBase(base string) string {
	if u, err := url.Parse(base); err == nil && u.Host != "" {
		return u.Host
	}
	return ""
}

func encodeLoginDeviceName() string {
	host, _ := os.Hostname()
	host = strings.TrimSuffix(strings.TrimSpace(host), ".local")
	runes := []rune(host)
	if len(runes) > 64 {
		runes = runes[:64]
	}
	if len(runes) == 0 {
		return ""
	}
	return url.PathEscape(string(runes))
}

func validCLIDeviceID(s string) bool {
	if len(s) < 8 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

// cliStableDeviceID 与官方 getStableCliDeviceId 同语义：
//  1. CODEBUDDY_DEVICE_ID / WORKBUDDY_DEVICE_ID（匹配 ^[a-z0-9-]{8,64}$）优先；
//  2. 否则持久化于 <UserConfigDir>/workbuddy2api/device-id（小写 UUID v4，0600，O_EXCL 防多进程竞争覆盖）。
//     目录不可写时本次回落内存 UUID，不阻断登录。
func cliStableDeviceID() string {
	for _, key := range []string{"CODEBUDDY_DEVICE_ID", "WORKBUDDY_DEVICE_ID"} {
		if v := strings.ToLower(strings.TrimSpace(os.Getenv(key))); validCLIDeviceID(v) {
			return v
		}
	}
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		return newLoginUUIDv4()
	}
	path := filepath.Join(dir, "workbuddy2api", "device-id")
	if raw, err := os.ReadFile(path); err == nil {
		if v := strings.ToLower(strings.TrimSpace(string(raw))); validCLIDeviceID(v) {
			return v
		}
	}
	id := newLoginUUIDv4()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return id
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		// 并发进程已抢先落盘 → 复用胜者的 ID，保证跨进程稳定。
		if raw, rerr := os.ReadFile(path); rerr == nil {
			if v := strings.ToLower(strings.TrimSpace(string(raw))); validCLIDeviceID(v) {
				return v
			}
		}
		return id
	}
	_, werr := f.WriteString(id + "\n")
	_ = f.Close()
	if werr != nil {
		return id
	}
	return id
}

func randomLoginHex32() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func newLoginUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
