// Package auth 解析 WorkBuddy auth 文件（嵌套形/扁平形双形态），
// 提供 refresh 后的原子写回。
package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"workbuddy2api/internal/logfmt"
)

// Auth 是归一化后的账号凭证（来源可以是插件 OAuth 嵌套形或手写扁平形）。
type Auth struct {
	// mu 串行化 RefreshToken 写与 SaveAtomic 读，防止并发写回半更新 token。
	mu sync.Mutex
	// credentialGeneration 单调标记 access/refresh token pair 变化，供在途请求
	// 把迟到响应归属到发出时的凭证代际。运行态，不持久化。
	credentialGeneration uint64
	// persistPending marks a refresh rotation that lives only in memory because
	// the atomic write failed. ReloadRefreshCredentials retries persistence
	// instead of adopting the stale on-disk token pair.
	persistPending bool

	AccessToken  string
	RefreshToken string
	ExpiresAt    int64 // Unix 秒
	// RefreshSucceededAt 最近一次成功取得/换发 token pair 的 Unix 秒。
	// 持久化于 auth 文件顶层 refresh_succeeded_at，供账号池识别回滚到旧一代凭证
	// 以及隔离旧会话迟到的 12153 失败；0 表示旧文件没有记录。
	RefreshSucceededAt int64
	Domain             string
	// realm 账号域（"cn" / "global"），落盘于 auth.realm（嵌套形）或顶层 realm（扁平形）。
	// 空 = 缺省：Realm() 按 domain 后缀回落，最终恒非空。
	//
	// 命名注记：Go 不允许字段与方法同名，持久化字段用未导出 realm，计算访问器用
	// 导出的 Realm()（跨包调用全部走方法）。Parse/SaveAtomic/login 在包内读写字段。
	realm        string
	UID          string
	EnterpriseID string
	Nickname     string
	FilePath     string // 来源文件；refresh 后原子写回此处

	// DeviceToken 设备风控 Token（X-Device-Token 头），来源 auth 文件的 device_token 键。
	// 缺省为空 = 不注入该头（容器内无桌面端 Turing SDK 的常见部署）。
	// 手写扁平形 auth 文件可直接写 "device_token": "..."；插件 OAuth 嵌套形
	// 顶层 device_token 也会被解析（与桌面端共用状态文件的部署方式）。
	DeviceToken string
}

// Lock 供同进程内其他包（upstream.RefreshToken）在改写 Auth 字段期间加锁。
func (a *Auth) Lock() { a.mu.Lock() }

// Unlock 释放 a.Lock 获取的锁。
func (a *Auth) Unlock() { a.mu.Unlock() }

// CredentialGenerationLocked 返回 token pair 的代际号；调用方必须已经持有 a.mu。
func (a *Auth) CredentialGenerationLocked() uint64 { return a.credentialGeneration }

// IfCredentialGeneration 在凭证代际匹配时持有 a.mu 执行 fn。
// fn 不得调用任何会再次获取 a.mu 的 Auth 方法。
func (a *Auth) IfCredentialGeneration(generation uint64, fn func()) bool {
	if a == nil || fn == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.credentialGeneration != generation {
		return false
	}
	fn()
	return true
}

// CredentialTokens returns one locked copy of the access/refresh token pair.
func (a *Auth) CredentialTokens() (string, string) {
	if a == nil {
		return "", ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.AccessToken, a.RefreshToken
}

// MarkCredentialsChanged advances the generation after an external owner copied/replaced
// credential fields under a different lock (currently pool.SyncToDir).
func (a *Auth) MarkCredentialsChanged() {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.credentialGeneration++
	a.mu.Unlock()
}

// CredentialGeneration 返回 access/refresh token pair 的运行时代际号。
// token 字段的并发写入必须经 ReplaceCredentials 或 RefreshToken 的受锁写回。
func (a *Auth) CredentialGeneration() uint64 {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.credentialGeneration
}

// HasPendingPersistence reports a rotated credential pair that exists only in
// memory because the durable write failed.
func (a *Auth) HasPendingPersistence() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.persistPending
}

// ExpiresAtValue returns ExpiresAt under the Auth lock.
func (a *Auth) ExpiresAtValue() int64 {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ExpiresAt
}

// MarkCredentialsChangedLocked 在调用方已持有 a.mu 时推进凭证代际。
// 仅 token pair 发生实际变化后调用；禁止从包外直接调用。
func (a *Auth) MarkCredentialsChangedLocked() { a.credentialGeneration++ }

// ReplaceCredentials 在一个临界区内替换 token pair，并在内容确实变化时推进代际。
// 用于管理端/重载路径；上游刷新由 upstream.RefreshToken 在自己的写回临界区更新。
func (a *Auth) ReplaceCredentials(accessToken, refreshToken string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.AccessToken == accessToken && a.RefreshToken == refreshToken {
		return
	}
	a.AccessToken = accessToken
	a.RefreshToken = refreshToken
	a.credentialGeneration++
}

// AdoptLoadedMetadata updates a live Auth from a freshly parsed file without changing
// its pointer or credential generation. The parsed value is unpublished, so its
// fields are copied before locking the live object; this preserves Pool -> Auth lock
// ordering and avoids a callback while Pool.mu is held.
func (a *Auth) AdoptLoadedMetadata(loaded *Auth) {
	if a == nil || loaded == nil || a == loaded {
		return
	}
	uid := loaded.UID
	enterpriseID := loaded.EnterpriseID
	nickname := loaded.Nickname
	filePath := loaded.FilePath
	expiresAt := loaded.ExpiresAt
	refreshSucceededAt := loaded.RefreshSucceededAt
	domain := loaded.Domain
	realm := loaded.realm
	deviceToken := loaded.DeviceToken

	a.mu.Lock()
	defer a.mu.Unlock()
	a.UID = uid
	a.EnterpriseID = enterpriseID
	a.Nickname = nickname
	a.FilePath = filePath
	a.ExpiresAt = expiresAt
	a.RefreshSucceededAt = refreshSucceededAt
	a.Domain = domain
	a.realm = realm
	a.DeviceToken = deviceToken
}

// AccessTokenValue 加锁读取 AccessToken（出站请求头一律经此取值，勿直读字段）。
//
// 为什么必须加锁：RefreshToken 在 a.mu 内改写 AccessToken/RefreshToken/Domain/ExpiresAt
// （client.go「第 2 段（锁内）：校验快照一致后写回」），而所有出站请求头构造
// （ChatHeaders / BillingHeaders / fetchEnterpriseModels / fetchV3Models /
// global_models）与调度器的 token 检查都在锁外直读这些字段。生产上两侧真会并发：
// Scheduler.RunKeepaliveNow 定时对**每个**非禁用账号刷新（与是否有在途请求无关），
// 而 handler 正基于**同一个** *auth.Auth 指针构造请求头（Pool.AuthByUID/List 返回的
// 就是池内同一个对象）。无同步直读构成数据竞争，go test -race 实证：
//
//	WARNING: DATA RACE
//	Write at ... by goroutine:
//	  (*Client).RefreshToken()  internal/upstream/client.go:929
//	Previous read at ... by goroutine:
//	  (*Client).ChatHeaders()   internal/upstream/headers.go:224
//
// （回归测试 upstream.TestChatHeadersRacesRefreshToken）。
func (a *Auth) AccessTokenValue() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.AccessToken
}

// DeviceTokenValue returns the per-account device token under the Auth lock.
func (a *Auth) DeviceTokenValue() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.DeviceToken
}

// DomainValue 加锁读取 Domain（同 AccessTokenValue：RefreshToken 在锁内改写它）。
func (a *Auth) DomainValue() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.Domain
}

// RefreshTokenValue 加锁读取 RefreshToken（同 AccessTokenValue：RefreshToken 在锁内
// 改写它）。调度器的「有无凭证」前置守卫（checkin/keepalive/travel 的
// `a.RefreshToken == ""`）必须经此取值，勿直读字段。
//
// 与 #125 修的 AccessToken/Domain 属同一类：守卫是纯读、刷新是纯写，二者无同步即
// 构成数据竞争（RefreshToken 写回在 client.go「第 2 段（锁内）」的 `if tok.RefreshToken
// != ""` 分支）。go test -race 实证（回归测试 scheduler.TestKeepaliveGuardRacesRefreshToken）：
//
//	WARNING: DATA RACE
//	Read at ... by goroutine:
//	  (*Scheduler).RunKeepaliveNow()  internal/scheduler/scheduler.go:654
//	Previous write at ... by goroutine:
//	  (*Client).RefreshToken()        internal/upstream/client.go:931
func (a *Auth) RefreshTokenValue() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.RefreshToken
}

// RefreshSucceededAtValue returns the last successful refresh timestamp under the Auth lock.
func (a *Auth) RefreshSucceededAtValue() int64 {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.RefreshSucceededAt
}

// RefreshSucceededAtLocked returns RefreshSucceededAt while the caller already holds a.mu.
func (a *Auth) RefreshSucceededAtLocked() int64 { return a.RefreshSucceededAt }

// ExpiresAtLocked returns ExpiresAt while the caller already holds a.mu.
func (a *Auth) ExpiresAtLocked() int64 { return a.ExpiresAt }

// RefreshSnapshot returns a private copy of the credential fields used by refresh
// coordination and stale-session checks. The copy never carries the Auth mutex.
func (a *Auth) RefreshSnapshot() *Auth {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return &Auth{
		AccessToken:        a.AccessToken,
		RefreshToken:       a.RefreshToken,
		ExpiresAt:          a.ExpiresAt,
		RefreshSucceededAt: a.RefreshSucceededAt,
		Domain:             a.Domain,
		realm:              a.realm,
		UID:                a.UID,
		EnterpriseID:       a.EnterpriseID,
		Nickname:           a.Nickname,
		FilePath:           a.FilePath,
		DeviceToken:        a.DeviceToken,
	}
}

// SnapshotForRefresh returns a private credential snapshot and its generation under one lock.
func (a *Auth) SnapshotForRefresh() (*Auth, uint64) {
	if a == nil {
		return nil, 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return &Auth{
		AccessToken:        a.AccessToken,
		RefreshToken:       a.RefreshToken,
		ExpiresAt:          a.ExpiresAt,
		RefreshSucceededAt: a.RefreshSucceededAt,
		Domain:             a.Domain,
		realm:              a.realm,
		UID:                a.UID,
		EnterpriseID:       a.EnterpriseID,
		Nickname:           a.Nickname,
		FilePath:           a.FilePath,
		DeviceToken:        a.DeviceToken,
	}, a.credentialGeneration
}

// MatchesRefreshSnapshot reports whether the receiver still matches a private snapshot.
// The caller holds a.mu, or both values are private snapshots.
func (a *Auth) MatchesRefreshSnapshot(before *Auth) bool {
	if a == nil || before == nil {
		return false
	}
	return a.UID == before.UID && a.EnterpriseID == before.EnterpriseID &&
		a.DeviceToken == before.DeviceToken && a.Domain == before.Domain &&
		ResolveRealm(a.realm, a.Domain) == ResolveRealm(before.realm, before.Domain) &&
		a.AccessToken == before.AccessToken && a.RefreshToken == before.RefreshToken &&
		a.ExpiresAt == before.ExpiresAt && a.RefreshSucceededAt == before.RefreshSucceededAt
}

// ReadStoredSession reads and parses the auth file backing this Auth. It is used
// on failure paths to notice that another process has already rotated credentials
// before applying a late session-dead result to the old generation.
func (a *Auth) ReadStoredSession() (*Auth, error) {
	if a == nil {
		return nil, fmt.Errorf("no auth")
	}
	a.mu.Lock()
	path, uid := a.FilePath, a.UID
	a.mu.Unlock()
	if path == "" {
		return nil, fmt.Errorf("no auth file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	disk, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	if uid != "" && disk.UID != uid {
		return nil, fmt.Errorf("auth file owner changed")
	}
	disk.FilePath = path
	return disk, nil
}

// RefreshLockPath returns the durable auth file used for cross-process refresh coordination.
func (a *Auth) RefreshLockPath() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.FilePath
}

// ReloadRefreshCredentials imports a rotated credential pair from the durable auth file.
// It rejects an owner mismatch and advances generation when the token pair changed or
// another process extended the expiry. A refresh whose write previously failed is
// persisted again rather than overwritten by the stale on-disk token pair.
func (a *Auth) ReloadRefreshCredentials() (bool, error) {
	if a == nil {
		return false, fmt.Errorf("no auth for refresh")
	}
	a.mu.Lock()
	path, uid := a.FilePath, a.UID
	pending := a.persistPending
	if pending {
		err := a.saveAtomicLocked()
		if err == nil {
			a.persistPending = false
		}
		a.mu.Unlock()
		if err != nil {
			return false, fmt.Errorf("refresh persistence unavailable")
		}
		return true, nil
	}
	a.mu.Unlock()
	if path == "" {
		return false, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("refresh credential reload failed")
	}
	disk, err := Parse(raw)
	if err != nil || disk.UID != uid {
		return false, fmt.Errorf("refresh credential reload failed")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.FilePath != path || a.UID != uid {
		return false, fmt.Errorf("refresh credential owner changed")
	}
	tokensChanged := a.AccessToken != disk.AccessToken || a.RefreshToken != disk.RefreshToken
	expiryExtended := disk.ExpiresAt > a.ExpiresAt
	successNewer := disk.RefreshSucceededAt > a.RefreshSucceededAt
	if !tokensChanged && !expiryExtended && !successNewer {
		return false, nil
	}
	if tokensChanged && disk.RefreshSucceededAt > 0 && a.RefreshSucceededAt > disk.RefreshSucceededAt {
		// 磁盘是更旧一代凭证（备份回滚/旧文件），不能覆盖内存里已经换发的新凭据。
		return false, nil
	}
	if tokensChanged {
		a.AccessToken = disk.AccessToken
		a.RefreshToken = disk.RefreshToken
		a.ExpiresAt = disk.ExpiresAt
		a.credentialGeneration++
	} else {
		a.ExpiresAt = disk.ExpiresAt
		a.credentialGeneration++
	}
	if disk.RefreshSucceededAt > 0 {
		a.RefreshSucceededAt = disk.RefreshSucceededAt
	}
	a.Domain = disk.Domain
	a.realm = disk.realm
	a.DeviceToken = disk.DeviceToken
	return true, nil
}

// globalEnabled 全局开关：global realm 是否路由（D5 双保险）。
// 默认开启（与 config global.enabled 缺省 true 一致）：Realm() 正常按显式 realm/
// domain 判定 global/cn。显式 SetGlobalEnabled(false)（config "enabled": false）关闭
// → 逃生门：纯 CN 部署，即便 auth 文件写了 realm=global 或 domain 为 .workbuddy.ai
// 也恒判 cn——「关了才锁死」的单一闸口集中收敛在 Realm()/IsGlobal() 里。
var globalEnabled atomic.Bool

func init() { globalEnabled.Store(true) }

// SetGlobalEnabled 注入 global realm 路由开关（false = 锁死纯 CN，逃生门）。
func SetGlobalEnabled(enabled bool) { globalEnabled.Store(enabled) }

// Realm 返回账号的归一化域：显式 Realm=="global" 或 domain 后缀 .workbuddy.ai → "global"，
// 否则 "cn"。显式 global 优先于 domain 回落（D1）。
// 全局开关 SetGlobalEnabled(false) 时恒 "cn"（逃生门：纯 CN 锁定，不影响默认行为）。
// 空 realm + 空 domain → "cn"（老 CN 凭证零回归）。
func (a *Auth) Realm() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.realmLocked()
}

// realmLocked Realm 的无锁内部实现：仅限**已持 a.mu** 的调用方使用（sync.Mutex 不可重入，
// 锁内再调 Realm() 会自锁）。realm 由 BackfillRealm 改写、Domain 由 RefreshToken 在锁内
// 改写，故读取必须与写方同锁（理由见 AccessTokenValue 注释）。
func (a *Auth) realmLocked() string {
	if !globalEnabled.Load() {
		return "cn"
	}
	if strings.TrimSpace(a.realm) == "global" || isGlobalDomain(a.Domain) {
		return "global"
	}
	return "cn"
}

// ResolveRealm 归一化 realm（cn/global）：显式非空优先，否则按原始 domain 推断
// （isGlobalDomain）。不受逃生门影响（逃生门是路由锁，不应影响标识判定）；
// domain 也为空 → "cn"（老 CN 凭证零回归）。
func ResolveRealm(explicit, domain string) string {
	if r := strings.TrimSpace(explicit); r != "" {
		return r
	}
	if isGlobalDomain(domain) {
		return "global"
	}
	return "cn"
}

// BackfillRealm 为缺省 realm 标识的账号持久化补标识：a.realm 为空时按「原始 domain 推断」
// 写回（cn/global），返回 (是否有变更, 归一化后的 realm)。已有标识不动（幂等）。
//
// 注意用 isGlobalDomain(a.Domain) 直接推断，而非 Realm()——Realm() 在逃生门
// （SetGlobalEnabled(false)）下恒降级 cn，把 global 账号写死成 cn 会永久污染凭证
// （逃生门是纯 CN 部署的临时锁，不应改写落盘数据）。domain 也为空时写 "cn"（老 CN 凭证）。
func (a *Auth) BackfillRealm() (bool, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.backfillRealmLocked()
}

// backfillRealmLocked is the lock-held implementation shared by persistence paths.
func (a *Auth) backfillRealmLocked() (bool, string) {
	if strings.TrimSpace(a.realm) != "" {
		return false, a.realm
	}
	r := ResolveRealm("", a.Domain)
	a.realm = r
	return true, r
}

// PrepareRefreshPersistence checks that an account with a durable path can still write
// a temporary file beside its current auth file before a one-time refresh token is sent.
// FilePath-less in-memory accounts remain supported for tests and ephemeral callers.
func (a *Auth) PrepareRefreshPersistence() error {
	if a == nil {
		return fmt.Errorf("no auth for refresh")
	}
	a.mu.Lock()
	path := a.FilePath
	a.mu.Unlock()
	if path == "" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("refresh persistence unavailable")
	}
	// saveAtomicLocked uses the fixed sibling path FilePath+".tmp". Probe that
	// exact path rather than a random temporary name; otherwise a directory or
	// unwritable file at the real commit path could still consume a one-time RT.
	tmpPath := path + ".tmp"
	if info, statErr := os.Stat(tmpPath); statErr == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refresh persistence unavailable")
		}
		f, openErr := os.OpenFile(tmpPath, os.O_WRONLY, 0)
		if openErr != nil {
			return fmt.Errorf("refresh persistence unavailable")
		}
		if closeErr := f.Close(); closeErr != nil {
			return fmt.Errorf("refresh persistence unavailable")
		}
		return nil
	} else if !os.IsNotExist(statErr) {
		return fmt.Errorf("refresh persistence unavailable")
	}
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("refresh persistence unavailable")
	}
	if closeErr := f.Close(); closeErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("refresh persistence unavailable")
	}
	if removeErr := os.Remove(tmpPath); removeErr != nil {
		return fmt.Errorf("refresh persistence unavailable")
	}
	return nil
}

// CommitRefreshIfCurrent applies a refresh response only to the credential generation
// that issued it, backfills realm and persists the resulting credentials before returning.
// A persistence error is returned without rolling back an already-rotated refresh token:
// the old token may have been consumed by the upstream and must not be replayed in memory.
func (a *Auth) CommitRefreshIfCurrent(generation uint64, accessToken, refreshToken, domain string, expiresAt int64) (bool, error) {
	if a == nil {
		return false, fmt.Errorf("no auth for refresh")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.credentialGeneration != generation {
		return false, nil
	}
	if strings.TrimSpace(accessToken) == "" {
		return false, fmt.Errorf("refresh response missing accessToken")
	}
	oldAccess, oldRefresh, oldExpires, oldSuccess := a.AccessToken, a.RefreshToken, a.ExpiresAt, a.RefreshSucceededAt
	a.AccessToken = accessToken
	if refreshToken != "" {
		a.RefreshToken = refreshToken
	}
	if domain != "" {
		a.Domain = domain
	}
	if expiresAt > 0 {
		a.ExpiresAt = expiresAt
	}
	successAt := time.Now().Unix()
	if successAt < oldSuccess {
		successAt = oldSuccess // 时钟回拨时不把续期水位倒退
	}
	a.RefreshSucceededAt = successAt
	a.backfillRealmLocked()
	if a.AccessToken != oldAccess || a.RefreshToken != oldRefresh || a.ExpiresAt != oldExpires || a.RefreshSucceededAt != oldSuccess {
		a.MarkCredentialsChangedLocked()
	}
	if a.FilePath != "" {
		if err := a.saveAtomicLocked(); err != nil {
			a.persistPending = true
			return true, err
		}
	}
	a.persistPending = false
	return true, nil
}

// RealmStored 直读持久化的 realm 标识（可能为空 = 未 backfill 的旧文件，Realm() 会 fallback）。
func (a *Auth) RealmStored() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.realm
}

// IsGlobal 报告账号是否属于 global realm（= Realm() == "global"）。
func (a *Auth) IsGlobal() bool { return a.Realm() == "global" }

// isGlobalDomain 判定 domain 是否指向 www.workbuddy.ai 家族。
// 同时接受裸域 workbuddy.ai 与任意子域（HasSuffix("www.workbuddy.ai") 或裸域本身）。
func isGlobalDomain(d string) bool {
	d = strings.ToLower(strings.TrimSpace(d))
	return d == "workbuddy.ai" || strings.HasSuffix(d, ".workbuddy.ai")
}

// NeedsRefresh 报告 token 是否将在 within 内过期（或已过期/无 expiry）。
func (a *Auth) NeedsRefresh(within time.Duration) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ExpiresAt <= 0 {
		return true
	}
	return time.Now().Add(within).Unix() >= a.ExpiresAt
}

const (
	maxAuthExpiryUnix = 253402300799
	milliExpiryCutoff = 1_000_000_000_000
)

var (
	errInvalidAuthExpiry   = fmt.Errorf("storage_parse_error: invalid expiresAt")
	errAmbiguousAuthExpiry = fmt.Errorf("storage_parse_error: duplicate expiresAt")
)

// authExpiry accepts integer Unix seconds/milliseconds, integral decimals and
// quoted numeric seconds/milliseconds. Integer inputs keep the historical
// normalization (milliseconds divided by 1000, non-positive/out-of-range values
// treated as unknown); malformed strings and lossy decimals are rejected.
type authExpiry int64

func (e *authExpiry) UnmarshalJSON(raw []byte) error {
	if n, err := strconv.ParseInt(string(raw), 10, 64); err == nil {
		*e = authExpiry(n)
		return nil
	}
	n, ok := parseAuthExpiry(raw)
	if !ok {
		return errInvalidAuthExpiry
	}
	*e = authExpiry(n)
	return nil
}

func parseAuthExpiry(raw json.RawMessage) (int64, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, true
	}
	if raw[0] == '"' {
		var text string
		if json.Unmarshal(raw, &text) != nil {
			return 0, false
		}
		text = strings.TrimSpace(text)
		if text == "" || text[0] < '0' || text[0] > '9' {
			return 0, false
		}
		raw = json.RawMessage(text)
	} else if whole, fraction, found := bytes.Cut(raw, []byte(".")); found {
		if len(fraction) == 0 || len(bytes.TrimRight(fraction, "0")) != 0 {
			return 0, false
		}
		raw = whole
	}
	text := string(raw)
	if len(text) == 0 || len(text) > 19 || text[0] < '0' || text[0] > '9' {
		return 0, false
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, false
	}
	if n >= milliExpiryCutoff {
		n /= 1000
	}
	if n > maxAuthExpiryUnix {
		return 0, false
	}
	return n, true
}

func normalizeAuthExpiry(v int64) int64 {
	if v <= 0 {
		return 0
	}
	if v >= milliExpiryCutoff {
		v /= 1000
	}
	if v > maxAuthExpiryUnix {
		return 0
	}
	return v
}

// checkDuplicateAuthExpiry rejects duplicate expiresAt keys in any object so
// that two conflicting representations cannot silently pick the last one.
func checkDuplicateAuthExpiry(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := false
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, _ := keyTok.(string)
				if key == "expiresAt" {
					if seen {
						return errAmbiguousAuthExpiry
					}
					seen = true
				}
				if err := walk(); err != nil {
					return err
				}
			}
			_, err := dec.Token()
			return err
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err := dec.Token()
			return err
		}
		return nil
	}
	return walk()
}

// parseAuthSuccessAt parses the optional top-level refresh_succeeded_at marker.
// Missing, null or malformed values are treated as unknown (0) so older auth
// files keep loading.
func parseAuthSuccessAt(raw json.RawMessage) int64 {
	if len(raw) == 0 || string(raw) == "null" {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) != nil || n <= 0 || n > maxAuthExpiryUnix {
		return 0
	}
	return n
}

// Parse 兼容两种磁盘形态：
//
//	嵌套形 {"auth":{...},"account":{...}}  （插件 OAuth 输出）
//	扁平形 {"accessToken":...,"uid":...}   （手写/旧版）
func Parse(raw []byte) (*Auth, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty auth storage")
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("storage_parse_error: %w", err)
	}
	if err := checkDuplicateAuthExpiry(raw); errors.Is(err, errAmbiguousAuthExpiry) {
		return nil, err
	}
	var a Auth
	if _, nested := probe["auth"]; nested {
		var n struct {
			Auth struct {
				AccessToken        string          `json:"accessToken"`
				RefreshToken       string          `json:"refreshToken"`
				ExpiresAt          authExpiry      `json:"expiresAt"`
				RefreshSucceededAt json.RawMessage `json:"refresh_succeeded_at"`
				Domain             string          `json:"domain"`
				Realm              string          `json:"realm"`
			} `json:"auth"`
			Account struct {
				UID          string `json:"uid"`
				EnterpriseID string `json:"enterpriseId"`
				Nickname     string `json:"nickname"`
			} `json:"account"`
			// DeviceToken 顶层 device_token（嵌套形与扁平形共用）。
			// 放在 auth 段之外，手写时无需嵌进 auth 对象，降低配置门槛。
			DeviceToken string `json:"device_token"`
		}
		if err := json.Unmarshal(raw, &n); err != nil {
			return nil, fmt.Errorf("storage_parse_error: %w", err)
		}
		a = Auth{
			AccessToken:  n.Auth.AccessToken,
			RefreshToken: n.Auth.RefreshToken,
			ExpiresAt:    normalizeAuthExpiry(int64(n.Auth.ExpiresAt)),
			Domain:       n.Auth.Domain,
			realm:        n.Auth.Realm,
			UID:          n.Account.UID,
			EnterpriseID: n.Account.EnterpriseID,
			Nickname:     n.Account.Nickname,
			DeviceToken:  n.DeviceToken,
		}
	} else {
		var f struct {
			AccessToken  string     `json:"accessToken"`
			RefreshToken string     `json:"refreshToken"`
			ExpiresAt    authExpiry `json:"expiresAt"`
			Domain       string     `json:"domain"`
			Realm        string     `json:"realm"`
			UID          string     `json:"uid"`
			EnterpriseID string     `json:"enterpriseId"`
			Nickname     string     `json:"nickname"`
			DeviceToken  string     `json:"device_token"`
		}
		if err := json.Unmarshal(raw, &f); err != nil {
			return nil, fmt.Errorf("storage_parse_error: %w", err)
		}
		a = Auth{
			AccessToken:  f.AccessToken,
			RefreshToken: f.RefreshToken,
			ExpiresAt:    normalizeAuthExpiry(int64(f.ExpiresAt)),
			Domain:       f.Domain,
			realm:        f.Realm,
			UID:          f.UID,
			EnterpriseID: f.EnterpriseID,
			Nickname:     f.Nickname,
			DeviceToken:  f.DeviceToken,
		}
	}
	// refresh_succeeded_at 位于顶层（login.sh / 换发写回均写顶层）；嵌套形
	// 也兼容放在 auth 段内的旧写法。
	if rawSuccess, ok := probe["refresh_succeeded_at"]; ok {
		a.RefreshSucceededAt = parseAuthSuccessAt(rawSuccess)
	} else if a.RefreshSucceededAt == 0 {
		var nested struct {
			Auth struct {
				RefreshSucceededAt json.RawMessage `json:"refresh_succeeded_at"`
			} `json:"auth"`
		}
		if json.Unmarshal(raw, &nested) == nil {
			a.RefreshSucceededAt = parseAuthSuccessAt(nested.Auth.RefreshSucceededAt)
		}
	}
	if strings.TrimSpace(a.AccessToken) == "" {
		return nil, fmt.Errorf("parse_error: missing accessToken")
	}
	return &a, nil
}

var (
	renameAuthFile       = os.Rename
	authRenameRetryDelay = 20 * time.Millisecond
)

// SaveAtomic 以嵌套形原子写回 FilePath（tmp + rename），保持嵌套形（插件可读）格式。
// 全程持 a.mu：防止与 RefreshToken 修改 token 字段并发，杜绝写回半更新。
// 防御：accessToken 为空时拒绝写回，避免误用空凭证覆盖有效文件。
func (a *Auth) SaveAtomic() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.saveAtomicLocked(); err != nil {
		return err
	}
	a.persistPending = false
	return nil
}

// buildAuthDocLocked merges credential fields into the existing file so fields
// owned by the official client (policies, extensions, account metadata) survive
// a gateway write-back. If the file cannot be decoded, it falls back to the
// nested document shape this gateway has always written.
func (a *Auth) buildAuthDocLocked() (map[string]any, error) {
	fresh := map[string]any{
		"auth": map[string]any{
			"accessToken":  a.AccessToken,
			"refreshToken": a.RefreshToken,
			"expiresAt":    a.ExpiresAt,
			"domain":       a.Domain,
			"realm":        a.realm,
		},
		"account": map[string]any{
			"uid":          a.UID,
			"enterpriseId": a.EnterpriseID,
			"nickname":     a.Nickname,
		},
	}
	// DeviceToken 非空才写回顶层 device_token：避免在无该字段的旧文件里引入空键
	// （保持与插件 OAuth 输出形状一致，插件读取忽略未知键）。
	if a.DeviceToken != "" {
		fresh["device_token"] = a.DeviceToken
	}
	if a.RefreshSucceededAt > 0 {
		fresh["refresh_succeeded_at"] = a.RefreshSucceededAt
	}
	raw, err := os.ReadFile(a.FilePath)
	if err != nil {
		return fresh, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var existing map[string]any
	if err := dec.Decode(&existing); err != nil || existing == nil {
		return fresh, nil
	}
	if authObj, ok := existing["auth"].(map[string]any); ok {
		if account, ok := existing["account"].(map[string]any); ok {
			if uid, _ := account["uid"].(string); uid != "" && a.UID != "" && uid != a.UID {
				return nil, fmt.Errorf("save refused: auth file owner changed")
			}
		} else {
			existing["account"] = map[string]any{
				"uid":          a.UID,
				"enterpriseId": a.EnterpriseID,
				"nickname":     a.Nickname,
			}
		}
		authObj["accessToken"] = a.AccessToken
		authObj["refreshToken"] = a.RefreshToken
		authObj["expiresAt"] = a.ExpiresAt
		authObj["domain"] = a.Domain
		authObj["realm"] = a.realm
		if _, ok := existing["device_token"]; !ok && a.DeviceToken != "" {
			existing["device_token"] = a.DeviceToken
		}
		if a.RefreshSucceededAt > 0 {
			existing["refresh_succeeded_at"] = a.RefreshSucceededAt
		}
		return existing, nil
	}
	if uid, _ := existing["uid"].(string); uid != "" && a.UID != "" && uid != a.UID {
		return nil, fmt.Errorf("save refused: auth file owner changed")
	}
	existing["accessToken"] = a.AccessToken
	existing["refreshToken"] = a.RefreshToken
	existing["expiresAt"] = a.ExpiresAt
	existing["domain"] = a.Domain
	existing["realm"] = a.realm
	if _, ok := existing["device_token"]; !ok && a.DeviceToken != "" {
		existing["device_token"] = a.DeviceToken
	}
	if a.RefreshSucceededAt > 0 {
		existing["refresh_succeeded_at"] = a.RefreshSucceededAt
	}
	return existing, nil
}

// saveAtomicLocked writes the current credential snapshot while a.mu is held.
func (a *Auth) saveAtomicLocked() error {
	if strings.TrimSpace(a.AccessToken) == "" {
		return fmt.Errorf("save refused: empty accessToken (uid=%s)", a.UID)
	}
	if a.FilePath == "" {
		return fmt.Errorf("no FilePath set")
	}
	doc, err := a.buildAuthDocLocked()
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	tmp := a.FilePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := renameAuthFile(tmp, a.FilePath); err != nil {
		if !transientRefreshRename(err) {
			_ = os.Remove(tmp)
			return err
		}
		time.Sleep(authRenameRetryDelay)
		if retryErr := renameAuthFile(tmp, a.FilePath); retryErr != nil {
			_ = os.Remove(tmp)
			return retryErr
		}
	}
	return nil
}

// AuthFileGlob auth 文件的统一 glob 模式（宽侧：workbuddy*.json）。
// 网关 LoadDir 与 cmd 运维工具（signin/credit/trial）共用此单一来源——
// 此前 cmd 侧私用 workbuddy-*.json 窄模式，不带连字符的文件（如
// workbuddy_new.json）被网关加载却被运维工具跳过，排障口径对不上
// （审查发现 10）。
const AuthFileGlob = "workbuddy*.json"

// LoadAuthFiles 返回 dir 下按 AuthFileGlob 匹配的 auth 文件清单（已排序）。
// 供 cmd 运维工具复用：只列文件、不解析不迁移（LoadDir 才做 backfill 等副作用），
// 保持 signin/credit/trial 原有的「逐文件 Parse、损坏即跳过/报行错」流程不变。
func LoadAuthFiles(dir string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, AuthFileGlob))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

// LoadDir 扫描并解析 dir 下 workbuddy*.json；解析失败的文件静默跳过（启动日志由调用方统计）。
// 顺带做 realm 标识存量迁移：对空 realm 的 auth 自动 backfill（原始 domain 推断）并 SaveAtomic
// 落盘，一次性把旧文件补上 realm 键。单个文件写失败不阻断启动（log WARN 继续），
// 避免历史 auth 目录个别文件不可写时整个服务起不来。
func LoadDir(dir string) ([]*Auth, error) {
	return loadDir(dir, false)
}

// LoadDirStrict is the watcher variant of LoadDir. It applies the same parsing and
// realm migration, but rejects an incomplete directory snapshot when any matching
// file cannot be read or parsed. This keeps an in-place half-written auth file from
// being mistaken for an intentional account deletion.
func LoadDirStrict(dir string) ([]*Auth, error) {
	return loadDir(dir, true)
}

func loadDir(dir string, strict bool) ([]*Auth, error) {
	files, err := LoadAuthFiles(dir)
	if err != nil {
		return nil, err
	}
	// seenUID 重复 UID 检测：同 UID 出现在多个文件时（双 realm 同名 UID 概率近零）
	// 打 WARN 告警含两文件路径，由「后载入者胜出」保持现状行为（不改变加载结果）。
	seenUID := make(map[string]string, len(files))
	var out []*Auth
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			if strict {
				return nil, fmt.Errorf("auth file read failed: %s", f)
			}
			continue
		}
		a, err := Parse(raw)
		if err != nil {
			if strict {
				return nil, fmt.Errorf("auth file parse failed: %s", f)
			}
			continue
		}
		a.FilePath = f
		if prev, ok := seenUID[a.UID]; ok {
			log.Printf("WARN: uid %s duplicated across %s and %s — 后者覆盖（不同 realm 同名 UID？）",
				logfmt.Label(a.UID, a.Nickname), prev, f)
		}
		seenUID[a.UID] = f
		if a.RealmStored() == "" {
			if changed, r := a.BackfillRealm(); changed {
				if err := a.SaveAtomic(); err != nil {
					log.Printf("WARN: auth %s realm backfill save: %v", logfmt.Label(a.UID, a.Nickname), err)
				} else if r == "global" {
					log.Printf("auth %s 存量迁移: 补 realm=global（domain=%s）", logfmt.Label(a.UID, a.Nickname), a.Domain)
				}
			}
		}
		out = append(out, a)
	}
	return out, nil
}
