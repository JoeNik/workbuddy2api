//go:build !windows && !aix && !darwin && !dragonfly && !freebsd && !illumos && !linux && !netbsd && !openbsd

package auth

import "os"

func transientRefreshRename(error) bool { return false }

func lockRefreshFile(*os.File) error   { return nil }
func unlockRefreshFile(*os.File) error { return nil }
func refreshLockOpenFlags() int        { return 0 }
func singleRefreshLockFile(_ *os.File, info os.FileInfo) bool {
	return info.Mode().IsRegular()
}
