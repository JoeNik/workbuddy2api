package pool

import (
	"workbuddy2api/internal/auth"
)

// CurrentAuthGeneration returns the live entry identity and its credential generation.
// It is useful for asynchronous operations that need to bind their later state writes
// to the same Auth object they started with.
func (p *Pool) CurrentAuthGeneration(uid string) (*auth.Auth, uint64, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	e, ok := p.byUID[uid]
	if !ok || e.a == nil {
		return nil, 0, false
	}
	return e.a, e.a.CredentialGeneration(), true
}
