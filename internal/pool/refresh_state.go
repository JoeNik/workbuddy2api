package pool

import (
	"time"

	"workbuddy2api/internal/auth"
)

// olderRefresh reports a credential generation older than the pool's known
// successful-refresh watermark. A zero timestamp means "unknown" (old auth file)
// and is never treated as a rollback.
func (e *entry) olderRefresh(succeededAt int64) bool {
	return e.refreshAt != nil && succeededAt > 0 && succeededAt < *e.refreshAt
}

// failuresAfterRefresh returns the effective consecutive 12153 count for timing.
// The first observation of a newer success only establishes a baseline so old
// snapshots keep their existing failure count; later refreshes clear it once the
// loaded credential is not disabled and not already expired.
func (e *entry) failuresAfterRefresh(succeededAt, expiresAt int64, now time.Time) (failures int, advanced bool) {
	nowUnix := now.Unix()
	if succeededAt <= 0 || succeededAt > nowUnix {
		return e.sessionDeadFails, false
	}
	if e.refreshAt != nil && succeededAt <= *e.refreshAt {
		return e.sessionDeadFails, false
	}
	if e.refreshAt != nil && !e.disabled && (expiresAt == 0 || expiresAt > nowUnix) {
		return 0, true
	}
	return e.sessionDeadFails, true
}

// observeRefreshLocked advances the refresh watermark and clears stale session
// failures atomically under the pool lock. Caller must hold p.mu.
func (p *Pool) observeRefreshLocked(e *entry, succeededAt, expiresAt int64, now time.Time) {
	failures, advanced := e.failuresAfterRefresh(succeededAt, expiresAt, now)
	if !advanced {
		return
	}
	if e.refreshAt != nil {
		p.dirty.Store(true)
	}
	e.sessionDeadFails = failures
	stamp := succeededAt
	e.refreshAt = &stamp
}

// quarantineLocked keeps the account's disable/cooling/scheduling state but removes
// its credentials from service until a credential at least as new as the recorded
// refresh watermark appears again. Caller must hold p.mu.
func (p *Pool) quarantineLocked(e *entry) {
	if e == nil || e.a == nil {
		return
	}
	uid := e.a.UID
	p.observeRefreshLocked(e, e.a.RefreshSucceededAtValue(), e.a.ExpiresAtValue(), time.Now())
	if p.quarantined == nil {
		p.quarantined = map[string]*entry{}
	}
	e.a = &auth.Auth{UID: uid}
	e.inFlight.Store(0)
	p.quarantined[uid] = e
	delete(p.byUID, uid)
	p.dirty.Store(true)
}

// supersededOnDisk notices that another process already rotated the credential
// file after the request's credential generation. A late 12153/disable report
// from the old session must not penalize the replacement.
func supersededOnDisk(a *auth.Auth) bool {
	if a == nil {
		return false
	}
	before := a.RefreshSnapshot()
	if before == nil || before.FilePath == "" {
		return false
	}
	disk, err := a.ReadStoredSession()
	if err != nil || disk == nil {
		return false
	}
	now := time.Now().Unix()
	if disk.RefreshSucceededAt <= 0 || disk.RefreshSucceededAt > now {
		return false
	}
	if disk.RefreshSucceededAt <= before.RefreshSucceededAt {
		return false
	}
	if disk.ExpiresAt > 0 && disk.ExpiresAt <= now {
		return false
	}
	return disk.AccessToken != before.AccessToken || disk.ExpiresAt > before.ExpiresAt ||
		(disk.ExpiresAt > now && disk.RefreshToken != "" && disk.RefreshToken != before.RefreshToken)
}
