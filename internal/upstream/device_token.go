// device_token.go X-Device-Token 的文件兜底读取（与桌面端共用状态文件）。
//
// 容器内无桌面端 Turing Shield SDK，无法像 Python fork（xiaofan6ya/converter.py）那样
// 现取 token。这里提供另一条路径：宿主把桌面端生成的 device token 落 /app/data/device_token
// （或任意挂载路径），网关定期读取注入。
//
// 国内版 5.13.x 的 token 约 5 分钟过期，真实长度约 1.2KB，新版可达 22-30KB；文件可能是
// 裸 token 或 {"token":"..."} 封装。读取结果只缓存 1 分钟，避免拿着已过期 token 出站；
// 超过 64KiB、格式非法或读失败则忽略（优雅降级不注入，不影响主流程）。
package upstream

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"time"
)

var (
	errDeviceTokenTooLarge = errors.New("device token file too large")
	errDeviceTokenInvalid  = errors.New("device token file malformed")
)

// deviceTokenFile 文件读取缓存 TTL。token 约 5 分钟有效，缓存必须明显短于有效期，
// 否则会在 token 过期后继续复用旧值。
const deviceTokenFileTTL = time.Minute

// deviceTokenFileMaxLen token 文件最大字节数。旧版约 1.2KB、新版可达 22-30KB；
// 64KiB 同时容纳 JSON 封装与未来增长，超过视为异常文件。
const deviceTokenFileMaxLen = 64 * 1024

// deviceTokenFileCache 缓存 device token 文件读取结果（path → token+读取时刻）。
type deviceTokenFileCache struct {
	mu      sync.Mutex
	path    string
	token   string
	readAt  time.Time
	lastErr error
}

var dtFileCache = &deviceTokenFileCache{}

// ReadDeviceTokenFile 读取并缓存 device token 文件；1 分钟内复用上次结果。
// 返回空串表示无可用 token（文件未配置 / 读失败 / 内容过长 / 格式非法）。
// 供 cmd/login 等独立工具复用同一套文件格式与校验规则。
func ReadDeviceTokenFile(path string) string {
	return readDeviceTokenFile(path)
}

// readDeviceTokenFile 读取并缓存 device token 文件；1 分钟内复用上次结果。
// 返回空串表示无可用 token（文件未配置 / 读失败 / 内容过长 / 空白 / 格式非法）。
func readDeviceTokenFile(path string) string {
	if path == "" {
		return ""
	}
	// 快路径：缓存命中且未过期，直接返回缓存值。注意全程持锁（defer Unlock）——
	// 含每分钟一次的过期重读（锁内 os.Stat + os.ReadFile）。调用频率低
	// （每分钟最多一次文件 IO，文件上限 64KiB），锁内 IO 可接受；若未来出现
	// NFS 挂载 + 高并发的部署形态，再上 singleflight 包住重读段（YAGNI，现在不做）。
	dtFileCache.mu.Lock()
	defer dtFileCache.mu.Unlock()
	if path == dtFileCache.path && time.Since(dtFileCache.readAt) < deviceTokenFileTTL {
		return dtFileCache.token
	}
	// 缓存未命中或过期：重新读文件。
	dtFileCache.path = path
	tok, err := readDeviceTokenValue(path)
	if err != nil {
		// 读失败：清空缓存 token，避免注入过期/错误的值。
		dtFileCache.token = ""
		dtFileCache.lastErr = err
		dtFileCache.readAt = time.Now()
		return ""
	}
	dtFileCache.token = tok
	dtFileCache.lastErr = nil
	dtFileCache.readAt = time.Now()
	return tok
}

// readDeviceTokenValue 读取 token 文件并解析为裸 token：
//   - 裸 token：trim 首尾空白后直接使用；
//   - JSON 封装：{"token":"..."}（桌面端/供给脚本可能写这种形态）。
//
// 解析后必须是非空的可见 ASCII（0x21-0x7E），不允许空白或控制字符。
func readDeviceTokenValue(path string) (string, error) {
	raw, err := readTrimmedFile(path, deviceTokenFileMaxLen)
	if err != nil {
		return "", err
	}
	tok := raw
	if strings.HasPrefix(raw, "{") {
		var obj struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal([]byte(raw), &obj); err != nil {
			return "", errDeviceTokenInvalid
		}
		tok = strings.TrimSpace(obj.Token)
	}
	if !validDeviceTokenValue(tok) {
		return "", errDeviceTokenInvalid
	}
	return tok, nil
}

// ValidDeviceToken 校验 token 为非空可见 ASCII（无空格/控制字符/非 ASCII）。
// 供 cmd/login 等独立工具校验环境变量中的原始 token。
func ValidDeviceToken(tok string) bool {
	return validDeviceTokenValue(tok)
}

// validDeviceTokenValue 校验 token 为非空可见 ASCII（无空格/控制字符/非 ASCII）。
func validDeviceTokenValue(tok string) bool {
	if tok == "" {
		return false
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] < 0x21 || tok[i] > 0x7e {
			return false
		}
	}
	return true
}

// readTrimmedFile 读文件并 trim 首尾空白，超过 maxLen 返回错误（拒绝过长内容）。
func readTrimmedFile(path string, maxLen int) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.Size() > int64(maxLen) {
		return "", errDeviceTokenTooLarge
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// ApplyDeviceTokenEnv 从标准环境变量补齐 Client.DeviceToken / DeviceTokenFile。
// 供 cmd/signin、cmd/credit、cmd/activity 等一次性工具复用服务端同款入口；
// 已显式配置的值优先，不被环境变量覆盖。
func (c *Client) ApplyDeviceTokenEnv() {
	if c == nil {
		return
	}
	if strings.TrimSpace(c.DeviceToken) == "" {
		for _, key := range []string{"WB2A_DEVICE_TOKEN", "WORKBUDDY_DEVICE_TOKEN"} {
			if v := strings.TrimSpace(os.Getenv(key)); v != "" {
				c.DeviceToken = v
				break
			}
		}
	}
	if strings.TrimSpace(c.DeviceTokenFile) == "" {
		for _, key := range []string{"WB2A_DEVICE_TOKEN_FILE", "WORKBUDDY_DEVICE_TOKEN_FILE"} {
			if v := strings.TrimSpace(os.Getenv(key)); v != "" {
				c.DeviceTokenFile = v
				break
			}
		}
	}
}
