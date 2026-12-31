package server

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
)

func TestChatCurrentGenerationErrClientAppliesGuardedPenalty(t *testing.T) {
	p := pool.New("")
	p.SetDegrade(1, time.Hour, 2*time.Hour)
	p.Add(&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999})
	up := newFakeUpstream(t, func(_ string) (int, string, bool) {
		return 400, `{"code":60001,"msg":"unknown business error"}`, false
	})
	h := NewHandler(Config{Pool: p, Upstream: up, MaxRotate: 1})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(`{"model":"glm-5.2","messages":[]}`)))

	st, ok := p.Status("u1")
	if !ok {
		t.Fatal("account disappeared")
	}
	if st.CoolKind != "degrade" || st.Reason != "consecutive failures" {
		t.Fatalf("current-generation ErrClient was not applied: %+v", st)
	}
}
