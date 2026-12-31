package pool

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestRefreshWatermarkClearsSessionDeadOnNewerCredential(t *testing.T) {
	p := New("")
	now := time.Now().Unix()
	p.Add(&auth.Auth{UID: "u1", AccessToken: "at1", RefreshToken: "rt1", ExpiresAt: now + 3600, RefreshSucceededAt: 100})
	if p.NoteSessionDead("u1") || p.NoteSessionDead("u1") {
		t.Fatal("two failures should not disable")
	}
	if fails, _ := p.sessionDeadFailsOf("u1"); fails != 2 {
		t.Fatalf("fails=%d want 2", fails)
	}

	p.Add(&auth.Auth{UID: "u1", AccessToken: "at2", RefreshToken: "rt2", ExpiresAt: now + 3600, RefreshSucceededAt: 200})
	if fails, _ := p.sessionDeadFailsOf("u1"); fails != 0 {
		t.Fatalf("newer refresh did not clear failures: %d", fails)
	}
	st, ok := p.Status("u1")
	if !ok || st.RefreshSucceededAt != 200 {
		t.Fatalf("status=%+v ok=%v, want refresh_succeeded_at=200", st, ok)
	}
}

func TestRefreshRollbackQuarantinesUntilNewerCredentialAppears(t *testing.T) {
	p := New("")
	now := time.Now().Unix()
	p.Add(&auth.Auth{UID: "u1", AccessToken: "at2", RefreshToken: "rt2", ExpiresAt: now + 3600, RefreshSucceededAt: 200})
	p.Add(&auth.Auth{UID: "u1", AccessToken: "old-at", RefreshToken: "old-rt", ExpiresAt: now + 3600, RefreshSucceededAt: 100})

	if _, ok := p.Status("u1"); ok {
		t.Fatal("rolled-back credential should be quarantined out of active pool")
	}
	p.mu.RLock()
	q := p.quarantined["u1"]
	p.mu.RUnlock()
	if q == nil {
		t.Fatal("quarantined entry missing")
	}
	if at, rt := q.a.CredentialTokens(); at != "" || rt != "" {
		t.Fatalf("quarantined entry kept credentials: (%q,%q)", at, rt)
	}

	// A credential at least as new as the watermark restores the account.
	p.Add(&auth.Auth{UID: "u1", AccessToken: "at3", RefreshToken: "rt3", ExpiresAt: now + 3600, RefreshSucceededAt: 300})
	st, ok := p.Status("u1")
	if !ok || st.RefreshSucceededAt != 300 {
		t.Fatalf("recovered status=%+v ok=%v", st, ok)
	}
	if at, rt := p.AuthByUID("u1").CredentialTokens(); at != "at3" || rt != "rt3" {
		t.Fatalf("recovered credentials=(%q,%q)", at, rt)
	}
	if len(p.quarantined) != 0 {
		t.Fatalf("quarantined map not cleared: %d", len(p.quarantined))
	}
}

func TestRefreshWatermarkPersistsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "state.json")
	now := time.Now().Unix()
	p := New(fp)
	p.Add(&auth.Auth{UID: "u1", AccessToken: "at2", RefreshToken: "rt2", ExpiresAt: now + 3600, RefreshSucceededAt: 200})
	p.Flush()
	p.Close()

	p2 := New(fp)
	defer p2.Close()
	if got := p2.byUID["u1"]; got == nil || got.refreshAt == nil || *got.refreshAt != 200 {
		t.Fatalf("restored refresh watermark=%v, want 200", got)
	}
	// After restart the watermark still rejects an older on-disk credential.
	p2.Add(&auth.Auth{UID: "u1", AccessToken: "old-at", RefreshToken: "old-rt", ExpiresAt: now + 3600, RefreshSucceededAt: 100})
	if _, ok := p2.Status("u1"); ok {
		t.Fatal("restored watermark did not quarantine rolled-back credential")
	}
}

func TestSupersededOnDiskBlocksStaleSessionDeadAndDisable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u1.json")
	now := time.Now().Unix()
	fixture := fmt.Sprintf(`{"refresh_succeeded_at":100,"auth":{"accessToken":"old-at","refreshToken":"old-rt","expiresAt":%d,"domain":""},"account":{"uid":"u1"}}`, now+3600)
	if err := os.WriteFile(path, []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := auth.Parse([]byte(fixture))
	if err != nil {
		t.Fatal(err)
	}
	a.FilePath = path
	p := New("")
	p.Add(a)
	generation := a.CredentialGeneration()

	// Another process rotated the account file after this request's credentials.
	newer := fmt.Sprintf(`{"refresh_succeeded_at":200,"auth":{"accessToken":"new-at","refreshToken":"new-rt","expiresAt":%d,"domain":""},"account":{"uid":"u1"}}`, now+7200)
	if err := os.WriteFile(path, []byte(newer), 0o600); err != nil {
		t.Fatal(err)
	}
	if outcome := p.NoteSessionDeadIfCurrent("u1", a, generation); outcome != SessionDeadStale {
		t.Fatalf("late session-dead outcome=%s, want stale", outcome)
	}
	if fails, _ := p.sessionDeadFailsOf("u1"); fails != 0 {
		t.Fatalf("late session-dead counted against newer credentials: %d", fails)
	}
	if p.ApplyFailureIfCurrent("u1", a, generation, Failure{Kind: FailureDisable, Reason: "12153"}) {
		t.Fatal("late disable failure was applied to newer credentials")
	}
	if st, ok := p.Status("u1"); !ok || st.Disabled {
		t.Fatalf("account state=%+v ok=%v, want enabled", st, ok)
	}
}

func TestClearSessionDeadIfCurrentObservesRefreshWatermark(t *testing.T) {
	p := New("")
	now := time.Now().Unix()
	a := &auth.Auth{UID: "u1", AccessToken: "at1", RefreshToken: "rt1", ExpiresAt: now + 3600, RefreshSucceededAt: 100}
	p.Add(a)
	if p.NoteSessionDead("u1") || p.NoteSessionDead("u1") {
		t.Fatal("two failures should not disable")
	}
	gen := a.CredentialGeneration()
	if committed, err := a.CommitRefreshIfCurrent(gen, "at2", "rt2", "", now+7200); err != nil || !committed {
		t.Fatalf("commit: committed=%v err=%v", committed, err)
	}
	newGen := a.CredentialGeneration()
	if !p.ClearSessionDeadIfCurrent("u1", a, newGen) {
		t.Fatal("ClearSessionDeadIfCurrent rejected current refresh generation")
	}
	if fails, _ := p.sessionDeadFailsOf("u1"); fails != 0 {
		t.Fatalf("failures after refresh=%d want 0", fails)
	}
	st, _ := p.Status("u1")
	if st.RefreshSucceededAt != a.RefreshSucceededAtValue() || st.RefreshSucceededAt <= 100 {
		t.Fatalf("status refresh_succeeded_at=%d want %d", st.RefreshSucceededAt, a.RefreshSucceededAtValue())
	}
}
