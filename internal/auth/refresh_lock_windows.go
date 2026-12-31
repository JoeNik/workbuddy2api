//go:build windows

package auth

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

// transientRefreshRename treats sharing/lock violations as retryable; access
// denied is permanent.
func transientRefreshRename(err error) bool {
	return errors.Is(err, syscall.Errno(32)) || errors.Is(err, syscall.Errno(33))
}

var refreshLockKernel32 = syscall.NewLazyDLL("kernel32.dll")
var refreshLockFileEx = refreshLockKernel32.NewProc("LockFileEx")
var refreshUnlockFileEx = refreshLockKernel32.NewProc("UnlockFileEx")

type refreshOverlapped struct {
	Internal     uintptr
	InternalHigh uintptr
	Offset       uint32
	OffsetHigh   uint32
	Event        syscall.Handle
}

func lockRefreshFile(f *os.File) error {
	var ov refreshOverlapped
	r1, _, err := refreshLockFileEx.Call(uintptr(syscall.Handle(f.Fd())), 0x2, 0, 1, 0, uintptr(unsafe.Pointer(&ov)))
	if r1 == 0 {
		return err
	}
	return nil
}

func unlockRefreshFile(f *os.File) error {
	var ov refreshOverlapped
	r1, _, err := refreshUnlockFileEx.Call(uintptr(syscall.Handle(f.Fd())), 0, 1, 0, uintptr(unsafe.Pointer(&ov)))
	if r1 == 0 {
		return err
	}
	return nil
}

func refreshLockOpenFlags() int { return 0 }

func singleRefreshLockFile(_ *os.File, info os.FileInfo) bool { return info.Mode().IsRegular() }
