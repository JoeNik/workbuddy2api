package auth

import (
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"testing"
)

func TestRefreshLockPathLowercasesBasenameLikeManager(t *testing.T) {
	dir := t.TempDir()
	mixed := filepath.Join(dir, "WorkBuddy-AbC.json")
	lower := filepath.Join(dir, "workbuddy-abc.json")
	disabledMixed := filepath.Join(dir, "WorkBuddy-AbC.json.disabled")

	gotMixed, err := refreshLockPath(mixed)
	if err != nil {
		t.Fatal(err)
	}
	gotLower, err := refreshLockPath(lower)
	if err != nil {
		t.Fatal(err)
	}
	gotDisabled, err := refreshLockPath(disabledMixed)
	if err != nil {
		t.Fatal(err)
	}
	if gotMixed != gotLower {
		t.Errorf("lock path mismatch by case:\n mixed: %s\n lower: %s", gotMixed, gotLower)
	}
	if gotDisabled != gotLower {
		t.Errorf("lock path .disabled mismatch:\n disabled: %s\n lower: %s", gotDisabled, gotLower)
	}

	// 与 Python filelock.py 对齐：sha256(basename.lower().removesuffix(".disabled"))[:24]。
	sum := sha256.Sum256([]byte("workbuddy-abc.json"))
	want := filepath.Join(dir, ".wb-refresh-"+fmt.Sprintf("%x", sum[:12])+".lock")
	if gotLower != want {
		t.Errorf("lock path = %q, want %q (sha256 of lowercased basename)", gotLower, want)
	}
}
