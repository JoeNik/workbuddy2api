//go:build darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd

package auth

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestSaveAtomicRetriesTransientRename(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "workbuddy-retry.json")
	a := &Auth{AccessToken: "at", RefreshToken: "rt", ExpiresAt: 1, UID: "u1", FilePath: fp}

	origRename := renameAuthFile
	origDelay := authRenameRetryDelay
	defer func() {
		renameAuthFile = origRename
		authRenameRetryDelay = origDelay
	}()

	calls := 0
	renameAuthFile = func(oldpath, newpath string) error {
		calls++
		if calls == 1 {
			return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: syscall.EBUSY}
		}
		return origRename(oldpath, newpath)
	}
	authRenameRetryDelay = time.Millisecond
	if err := a.SaveAtomic(); err != nil {
		t.Fatalf("save after transient rename: %v", err)
	}
	if calls != 2 {
		t.Fatalf("rename calls = %d, want 2", calls)
	}
	if _, err := os.Stat(fp + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temp file leaked after successful retry")
	}
	if _, err := os.Stat(fp); err != nil {
		t.Fatalf("saved auth file missing: %v", err)
	}

	calls = 0
	renameAuthFile = func(oldpath, newpath string) error {
		calls++
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: os.ErrPermission}
	}
	a.ReplaceCredentials("at2", "rt2")
	if err := a.SaveAtomic(); err == nil {
		t.Fatal("permanent rename error reported as success")
	}
	if calls != 1 {
		t.Fatalf("permanent rename retried: calls = %d", calls)
	}
	if _, err := os.Stat(fp + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temp file leaked after permanent failure")
	}
}
