package pool

import (
	"time"

	"workbuddy2api/internal/auth"
)

// FailureKind selects a pool transition without letting callers run code under the pool lock.
type FailureKind uint8

const (
	FailureNone FailureKind = iota
	FailureDisable
	FailureConsecutive
	FailureBreaker
	FailureCooldown
	FailureCreditCooldown
	FailureSoftRate
	FailureModelRate
	FailureModelBackoff
)

// Failure describes the account penalty for an already classified upstream error.
type Failure struct {
	Kind     FailureKind
	Duration time.Duration // fixed cooldown duration or soft rate base
	CoolKind CoolKind      // only for FailureCooldown
	ResetAt  time.Time     // optional upstream rate reset
	Model    string        // model-specific rate or backoff only
	Reason   string
}

// ApplyFailureIfCurrent verifies the selected pool entry and the credentials used for
// the request, then applies the transition in the same Pool → Auth critical section.
func (p *Pool) ApplyFailureIfCurrent(uid string, a *auth.Auth, generation uint64, failure Failure) bool {
	if a == nil {
		return false
	}
	if failure.Kind == FailureDisable && supersededOnDisk(a) {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.byUID[uid]
	if e == nil || e.a != a {
		return false
	}
	return a.IfCredentialGeneration(generation, func() {
		p.observeRefreshLocked(e, a.RefreshSucceededAtLocked(), a.ExpiresAtLocked(), time.Now())
		p.applyFailureLocked(e, failure)
	})
}

// ApplyFailure applies an already-classified failure to the current entry.
// Request paths with a captured generation should use ApplyFailureIfCurrent instead.
func (p *Pool) ApplyFailure(uid string, failure Failure) {
	if failure.Kind == FailureNone {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.byUID[uid]; e != nil {
		p.applyFailureLocked(e, failure)
	}
}

func (p *Pool) applyFailureLocked(e *entry, failure Failure) {
	switch failure.Kind {
	case FailureDisable:
		p.disableLocked(e, failure.Reason)
	case FailureConsecutive:
		p.noteFailuresLocked(e)
	case FailureBreaker:
		p.noteErrorLocked(e)
	case FailureCooldown:
		p.cooldownLocked(e, failure.CoolKind, time.Now().Add(failure.Duration), failure.Reason)
	case FailureCreditCooldown:
		resetAt := failure.ResetAt
		if resetAt.IsZero() {
			resetAt = nextDay4AM(time.Now())
		}
		p.cooldownLocked(e, CoolHard, resetAt, failure.Reason)
	case FailureSoftRate:
		p.cooldownSoftRateLocked(e, failure.Duration, failure.ResetAt, failure.Reason)
	case FailureModelRate:
		p.cooldownSoftForModelLocked(e, failure.Duration, failure.ResetAt, failure.Model, failure.Reason)
	case FailureModelBackoff:
		p.blockModelBackoffLocked(e, failure.Model, failure.Reason)
	}
}
