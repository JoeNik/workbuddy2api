package auth

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var refreshLocks sync.Map

// WithRefreshLock serializes same-path refresh attempts within one process. It is
// paired with the file lock below to cover separate gateway processes as well.
func WithRefreshLock(accountPath string) (func(), error) {
	if accountPath == "" {
		return func() {}, nil
	}
	abs, err := filepath.Abs(accountPath)
	if err != nil {
		return nil, fmt.Errorf("refresh coordination unavailable")
	}
	key := filepath.Clean(abs)
	if os.PathSeparator == '\\' {
		key = strings.ToLower(key)
	}
	value, _ := refreshLocks.LoadOrStore(key, &sync.Mutex{})
	lock := value.(*sync.Mutex)
	lock.Lock()
	releasePath := func() { lock.Unlock() }

	path, err := refreshLockPath(accountPath)
	if err != nil {
		releasePath()
		return nil, fmt.Errorf("refresh coordination unavailable")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|refreshLockOpenFlags(), 0o600)
	if err != nil {
		releasePath()
		return nil, fmt.Errorf("refresh coordination unavailable")
	}
	info, err := f.Stat()
	if err != nil || !singleRefreshLockFile(f, info) {
		_ = f.Close()
		releasePath()
		return nil, fmt.Errorf("refresh coordination unavailable")
	}
	if err := lockRefreshFile(f); err != nil {
		_ = f.Close()
		releasePath()
		return nil, fmt.Errorf("refresh coordination unavailable")
	}
	return func() {
		_ = unlockRefreshFile(f)
		_ = f.Close()
		releasePath()
	}, nil
}

func refreshLockPath(accountPath string) (string, error) {
	if accountPath == "" {
		return "", fmt.Errorf("no account path")
	}
	abs, err := filepath.Abs(accountPath)
	if err != nil {
		return "", err
	}
	// 与 manager filelock.py 的 .lower().removesuffix(b".disabled") 逐字对齐：
	// 文件名含大写字母时若各自哈希不同大小写，Go 与 Python 会锁不同文件。
	base := strings.ToLower(filepath.Base(accountPath))
	base = strings.TrimSuffix(base, ".disabled")
	return filepath.Join(filepath.Dir(abs), ".wb-refresh-"+shortRefreshHash(base)+".lock"), nil
}

func shortRefreshHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return fmt.Sprintf("%x", sum[:12])
}
