package auth

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRefreshWaitFileReplaceAndClear(t *testing.T) {
	dir := t.TempDir()
	account := filepath.Join(dir, "workbuddy-u1.json")
	w, err := OpenRefreshWait(account)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if w.Bytes() != nil {
		t.Fatalf("missing wait file should have nil bytes: %q", w.Bytes())
	}
	payload := []byte(`{"v":1,"state":"pending"}`)
	if err := w.Replace(payload); err != nil {
		t.Fatalf("replace: %v", err)
	}
	w2, err := OpenRefreshWait(account)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if !bytes.Equal(w2.Bytes(), payload) {
		t.Fatalf("reopen bytes = %q, want %q", w2.Bytes(), payload)
	}
	if err := w2.Replace(nil); err != nil {
		t.Fatalf("clear: %v", err)
	}
	w3, err := OpenRefreshWait(account)
	if err != nil {
		t.Fatalf("reopen after clear: %v", err)
	}
	if w3.Bytes() != nil {
		t.Fatalf("wait file not cleared: %q", w3.Bytes())
	}
}

func TestRefreshWaitFileRejectsOversizedAndStaleReplace(t *testing.T) {
	dir := t.TempDir()
	account := filepath.Join(dir, "workbuddy-u1.json")
	w, err := OpenRefreshWait(account)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Replace(bytes.Repeat([]byte("x"), refreshWaitLimit+1)); err == nil {
		t.Fatal("oversized wait record accepted")
	}
	if err := w.Replace([]byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	other, err := OpenRefreshWait(account)
	if err != nil {
		t.Fatal(err)
	}
	// External replacement outside the lock (e.g. restoring a backup).
	lockPath, err := refreshLockPath(account)
	if err != nil {
		t.Fatal(err)
	}
	waitPath := strings.TrimSuffix(lockPath, ".lock") + ".wait"
	if err := os.WriteFile(waitPath, []byte(`{"v":1,"state":"wait"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.Replace(nil); err == nil {
		t.Fatal("stale handle cleared a wait file replaced by another writer")
	}
	if err := other.Replace(nil); err == nil {
		t.Fatal("stale handle cleared a wait file replaced by another writer")
	}
	raw, err := os.ReadFile(waitPath)
	if err != nil || string(raw) != `{"v":1,"state":"wait"}` {
		t.Fatalf("wait file changed after rejected replace: %q err=%v", raw, err)
	}
}

func TestRefreshSucceededAtPersistAndReload(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "workbuddy-u1.json")
	a := &Auth{UID: "u1", AccessToken: "at1", RefreshToken: "rt1", ExpiresAt: 100, FilePath: fp}
	if err := a.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	gen := a.CredentialGeneration()
	committed, err := a.CommitRefreshIfCurrent(gen, "at2", "rt2", "", 200)
	if err != nil || !committed {
		t.Fatalf("commit: committed=%v err=%v", committed, err)
	}
	if a.RefreshSucceededAt <= 0 {
		t.Fatal("commit did not record refresh_succeeded_at")
	}
	raw, err := os.ReadFile(fp)
	if err != nil {
		t.Fatal(err)
	}
	disk, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if disk.RefreshSucceededAt != a.RefreshSucceededAt {
		t.Fatalf("persisted refresh_succeeded_at=%d want %d", disk.RefreshSucceededAt, a.RefreshSucceededAt)
	}

	// A backup file from an older generation must not overwrite newer in-memory credentials.
	old := &Auth{UID: "u1", AccessToken: "old-at", RefreshToken: "old-rt", ExpiresAt: 50, RefreshSucceededAt: 1, FilePath: fp}
	if err := old.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := a.ReloadRefreshCredentials()
	if err != nil {
		t.Fatal(err)
	}
	if reloaded {
		t.Fatal("rollback to older refresh_succeeded_at was adopted")
	}
	if at, rt := a.CredentialTokens(); at != "at2" || rt != "rt2" {
		t.Fatalf("rollback replaced live credentials: (%q,%q)", at, rt)
	}

	// A newer rotated file is adopted and advances generation.
	newer := &Auth{UID: "u1", AccessToken: "at3", RefreshToken: "rt3", ExpiresAt: 300, RefreshSucceededAt: a.RefreshSucceededAt + 10, FilePath: fp}
	if err := newer.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	reloaded, err = a.ReloadRefreshCredentials()
	if err != nil || !reloaded {
		t.Fatalf("newer reload: reloaded=%v err=%v", reloaded, err)
	}
	if at, rt := a.CredentialTokens(); at != "at3" || rt != "rt3" {
		t.Fatalf("newer credentials not adopted: (%q,%q)", at, rt)
	}
	if a.RefreshSucceededAt != newer.RefreshSucceededAt {
		t.Fatalf("refresh watermark=%d want %d", a.RefreshSucceededAt, newer.RefreshSucceededAt)
	}
}

func TestParseRefreshSucceededAtCompat(t *testing.T) {
	top, err := Parse([]byte(`{"refresh_succeeded_at":123,"auth":{"accessToken":"at","refreshToken":"rt","expiresAt":100,"refresh_succeeded_at":456},"account":{"uid":"u1"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if top.RefreshSucceededAt != 123 {
		t.Fatalf("top-level refresh_succeeded_at=%d want 123", top.RefreshSucceededAt)
	}
	nested, err := Parse([]byte(`{"auth":{"accessToken":"at","refreshToken":"rt","expiresAt":100,"refresh_succeeded_at":456},"account":{"uid":"u1"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if nested.RefreshSucceededAt != 456 {
		t.Fatalf("nested refresh_succeeded_at=%d want 456", nested.RefreshSucceededAt)
	}
	legacy, err := Parse([]byte(`{"auth":{"accessToken":"at","refreshToken":"rt","expiresAt":100},"account":{"uid":"u1"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if legacy.RefreshSucceededAt != 0 {
		t.Fatalf("legacy file should have zero watermark: %d", legacy.RefreshSucceededAt)
	}
}
