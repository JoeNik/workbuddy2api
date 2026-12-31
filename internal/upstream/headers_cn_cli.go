package upstream

import (
	"net/http"
	"os"
	"strings"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/session"
)

// CN 默认 Linux CLI 协议身份档常量。
//
// 取值逐头对齐官方 npm 包 @tencent-ai/codebuddy-code@2.191.3 真实源码：
//   - UserAgentHttpInterceptor + CliClientInfoProvider → `CLI/2.191.3 CodeBuddy/2.191.3`；
//   - CliAuthHeaderInterceptor.injectClientIdentityHeaders → 所有第一方请求注入
//     X-Client-Version / X-Client-Platform(linux) / X-Client-Product(CodeBuddy)；
//   - 官方 Linux CLI 豁免 X-Device-Token（bundle 内 vendor/turing 仅 darwin/win32）；
//   - enterpriseHeaders() 的 X-Domain = account.domain || endpoint authority
//     （CN endpoint = https://copilot.tencent.com，不是桌面渲染域 www.workbuddy.cn）。
const (
	cnCLIUserAgent     = "CLI/2.191.3 CodeBuddy/2.191.3"
	cnCLIVersion       = "2.191.3"
	cnCLIPlatform      = "linux"
	cnCLIProduct       = "CodeBuddy"
	cnCLIDefaultDomain = "copilot.tencent.com"

	cnCLIOSVersion          = "Linux"
	cnCLINodeRuntimeVersion = "v24.21.0"
)

// cnIdentityCLI 报告该账号是否使用 CN Linux CLI 2.191.3 身份档出站。
// 仅作用于 CN 账号；global 账号恒 false。优先级：Client.CNIdentity > env WB2A_CN_IDENTITY > 默认 "cli"。
// 只有显式 "desktop"（大小写/空白不敏感）回退桌面档，其余一律走新默认 CLI 档。
func (c *Client) cnIdentityCLI(a *auth.Auth) bool {
	if a == nil || a.IsGlobal() {
		return false
	}
	id := ""
	if c != nil {
		id = c.CNIdentity
	}
	if id == "" {
		id = os.Getenv("WB2A_CN_IDENTITY")
	}
	return !strings.EqualFold(strings.TrimSpace(id), "desktop")
}

// cnCLIDomain 返回 CN CLI 档的 X-Domain：账号自身 domain 优先，空则 copilot.tencent.com。
func cnCLIDomain(a *auth.Auth) string {
	if a != nil {
		if d := strings.TrimSpace(a.DomainValue()); d != "" {
			return d
		}
	}
	return cnCLIDefaultDomain
}

// injectCNCLIClientHeaders 注入官方 CliAuthHeaderInterceptor 的客户端三头。
func injectCNCLIClientHeaders(req *http.Request) {
	req.Header.Set("X-Client-Version", cnCLIVersion)
	req.Header.Set("X-Client-Platform", cnCLIPlatform)
	req.Header.Set("X-Client-Product", cnCLIProduct)
}

// chatHeadersCNCLI 构造 CN Linux CLI 2.191.3 的 chat 出站头。
//
// 与桌面档的差异（均来自 2.191.3 bundle 源码）：
//   - 统一 CLI UA + X-Client-* 三头，不发 X-Device-Token；
//   - X-Domain 取账号 domain（默认 copilot.tencent.com）；
//   - X-IDE-* = CLI / 2.191.3，X-Agent-Core = agent-cli，X-Feature-Module = cli_local，
//     X-Agent-Runtime = other（resolveSessionAgentRuntime 对非枚举值回落 other）；
//   - X-Root-Request-ID = X-Conversation-Request-ID；
//   - X-Private-Data：个人 false（DefaultModelOptimizationOff=false），企业 true
//     （isEnterpriseEditionAccount 触发 isModelOptimizationForcedOff）；
//   - 官方 CLI 不带 X-CodeBuddy-Request / X-Requested-With / baggage / B3 / trace 杂头。
func (c *Client) chatHeadersCNCLI(req *http.Request, a *auth.Auth, clientIP string, meta ChatMeta) {
	c.CommonHeaders(req, a)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent(a))
	if at := a.AccessTokenValue(); at != "" {
		req.Header.Set("Authorization", "Bearer "+at)
	} else {
		req.Header.Set("X-No-Authorization", "true")
	}
	if a.UID != "" {
		req.Header.Set("X-User-Id", a.UID)
	} else {
		req.Header.Set("X-No-User-Id", "true")
	}
	req.Header.Set("X-Domain", cnCLIDomain(a))
	if a.EnterpriseID != "" {
		req.Header.Set("X-Enterprise-Id", a.EnterpriseID)
		req.Header.Set("X-Tenant-Id", a.EnterpriseID)
	}
	req.Header.Set("X-Product", "SaaS")
	req.Header.Set("X-Agent-Purpose", "conversation")
	req.Header.Set("X-IDE-Name", "CLI")
	req.Header.Set("X-IDE-Type", "CLI")
	req.Header.Set("X-IDE-Version", cnCLIVersion)
	if a.EnterpriseID != "" {
		req.Header.Set("X-Private-Data", "true")
	} else {
		req.Header.Set("X-Private-Data", "false")
	}

	// 会话头：保留 v7 X-Conversation-ID 与轮级/消息级语义（上游缺 X-Conversation-ID 会
	// 报 11-128 conversation id missing）；Root 与轮级同值；不发 Trace/B3/baggage/acp。
	convReqID := meta.ConversationRequestID
	if convReqID == "" {
		convReqID = session.NewMessageID()
	}
	messageID := session.NewMessageID()
	if meta.ConversationID != "" {
		req.Header.Set("X-Conversation-ID", meta.ConversationID)
	} else if src := cacheKeySource(meta); src != "" {
		req.Header.Set("X-Conversation-ID", buildTimeOrderedUUID(a.UID, src, ""))
	} else {
		req.Header.Set("X-Conversation-ID", session.NewTimeOrderedID())
	}
	req.Header.Set("X-Conversation-Request-ID", convReqID)
	req.Header.Set("X-Conversation-Message-ID", messageID)
	req.Header.Set("X-Request-ID", messageID)
	req.Header.Set("X-Root-Request-ID", convReqID)

	agentType := meta.AgentType
	if agentType == "" {
		agentType = agentTypeMain
	}
	req.Header.Set("X-Agent-Type", agentType)
	req.Header.Set("X-Agent-Intent", agentIntentCraft)
	req.Header.Set("X-Agent-Core", "agent-cli")
	req.Header.Set("X-Feature-Module", "cli_local")
	req.Header.Set("X-Agent-Runtime", "other")

	req.Header.Set("X-Stainless-Lang", clientLang)
	req.Header.Set("X-Stainless-Package-Version", clientSDKVer)
	req.Header.Set("X-Stainless-OS", cnCLIOSVersion)
	req.Header.Set("X-Stainless-Arch", clientArch)
	req.Header.Set("X-Stainless-Runtime", clientRuntime)
	req.Header.Set("X-Stainless-Runtime-Version", cnCLINodeRuntimeVersion)
	req.Header.Set("X-Stainless-Retry-Count", "0")

	c.injectClientIP(req, clientIP)

	// 兜底剥离外部可能预塞的桌面/链路/设备头，保证头集合不与官方 CLI 混拼。
	for _, h := range []string{
		"X-Device-Token", "X-Machine-ID", "X-Session-ID", "X-Refresh-Token",
		"X-CodeBuddy-Request", "X-Requested-With", "baggage",
		"X-Trace-ID", "X-B3-TraceId", "X-B3-SpanId", "X-B3-ParentSpanId", "X-B3-Sampled",
		"b3", "traceparent", "acp-connection-id",
		"Origin", "Referer", "Accept-Language",
		"X-No-Enterprise-Id", "X-No-Department-Info",
	} {
		req.Header.Del(h)
	}
}

// refreshHeadersCNCLI 构造官方 Linux CLI 2.191.3 的 refresh 出站头。
// 官方 ExternalLinkAuthenticationProvider refresh 显式头只有 X-Domain / X-Refresh-Token /
// X-Auth-Refresh-Source: plugin（企业号另有 X-Enterprise-Id / X-Tenant-Id），不带旧 AT 的
// Authorization / X-User-Id，也不带 X-Device-Token。
func (c *Client) refreshHeadersCNCLI(req *http.Request, a *auth.Auth) {
	c.CommonHeaders(req, a)
	_, refreshToken := a.CredentialTokens()
	req.Header.Set("X-Refresh-Token", refreshToken)
	req.Header.Set("X-Auth-Refresh-Source", "plugin")
	req.Header.Set("X-Domain", cnCLIDomain(a))
	if a.EnterpriseID != "" {
		req.Header.Set("X-Enterprise-Id", a.EnterpriseID)
		req.Header.Set("X-Tenant-Id", a.EnterpriseID)
	}
	req.Header.Set("X-Request-ID", session.NewTraceID())
	for _, h := range []string{
		"Authorization", "X-User-Id", "X-No-Authorization", "X-No-User-Id",
		"X-Device-Token", "X-CodeBuddy-Request", "X-Requested-With",
		"Origin", "Referer", "Accept-Language",
	} {
		req.Header.Del(h)
	}
}
