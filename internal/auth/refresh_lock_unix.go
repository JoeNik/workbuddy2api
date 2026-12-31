//go:build darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd

package auth

import (
	"errors"
	"os"
	"syscall"
)

func transientRefreshRename(err error) bool {
	return errors.Is(err, syscall.EBUSY) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR)
}

func lockRefreshFile(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX) }

func unlockRefreshFile(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }

func refreshLockOpenFlags() int { return syscall.O_NOFOLLOW | syscall.O_NONBLOCK }

func singleRefreshLockFile(_ *os.File, info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 1
}
