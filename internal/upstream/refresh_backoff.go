package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	refreshBackoffBase = 60 * time.Second
	refreshBackoffMax  = 30 * time.Minute
	// MaxRetryAfter 本地上游 Retry-After 解析的封顶（与 0106 面板一致）。
	MaxRetryAfter = 6 * time.Hour
)

// ErrRefreshSuperseded marks a refresh attempt whose credentials were replaced
// while it was queued or in flight. Callers must not count the old result against
// the newer credential generation.
var ErrRefreshSuperseded = errors.New("refresh superseded by newer credentials")

type refreshDelay struct {
	until time.Time
	step  time.Duration
}

// delayedRefreshError carries the shared wait/backoff attached to a refresh failure.
// It unwraps to the classified upstream error so existing error-policy code keeps working.
type delayedRefreshError struct {
	cause  error
	wait   time.Duration
	step   time.Duration
	cached bool
}

func (e *delayedRefreshError) Error() string {
	if e.cause == nil {
		return fmt.Sprintf("token refresh delayed (%s)", e.wait.Round(time.Second))
	}
	return fmt.Sprintf("%v (retry after %s)", e.cause, e.wait.Round(time.Second))
}

func (e *delayedRefreshError) Unwrap() error { return e.cause }

// RefreshBackoff reports the temporary wait attached to a refresh error.
// cached=true means the failure came from a cached/shared wait record and no
// upstream refresh request was sent by this call.
func RefreshBackoff(err error) (wait time.Duration, cached bool) {
	var d *delayedRefreshError
	if !errors.As(err, &d) {
		return 0, false
	}
	return d.wait, d.cached
}

func cachedRefreshWait(wait time.Duration) error {
	ue := &Error{
		Kind:       ErrServer,
		Status:     http.StatusServiceUnavailable,
		Msg:        "Token refresh temporarily unavailable.",
		RetryAfter: wait,
	}
	return &delayedRefreshError{cause: ue, wait: wait, cached: true}
}

// pendingRefresh returns the in-process backoff for the same credential session.
// The caller must already hold the durable account file lock.
func (c *Client) pendingRefresh(key string, now time.Time) error {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	d, ok := c.refreshDelays[key]
	if !ok || !now.Before(d.until) {
		return nil
	}
	return cachedRefreshWait(d.until.Sub(now))
}

// temporaryRefreshFailure separates transient failures (network, 5xx, 408, 429,
// 以及非显式吊销的裸 12153) from explicit auth rejections and local persistence failures.
func temporaryRefreshFailure(err error) (temporary bool, retryAfter time.Duration) {
	if err == nil {
		return false, 0
	}
	var persist *RefreshPersistenceError
	if errors.As(err, &persist) {
		// A rotated pair is only in memory; the next call must retry persistence,
		// never wait behind a cached backoff.
		return false, 0
	}
	var ue *Error
	if errors.As(err, &ue) {
		switch {
		case ue.Kind == ErrSoftRate:
			return true, ue.RetryAfter
		case ue.Status == http.StatusRequestTimeout:
			return true, ue.RetryAfter
		case ue.Status >= 500 && ue.Status < 600, ue.Kind == ErrServer:
			return true, ue.RetryAfter
		case ue.Kind != ErrSessionDead && strings.Contains(ue.Msg, "12153"):
			// 裸 12153（无 invalid_grant / revoked / Offline session 证据）不判死，
			// 走 1/2/4/8/16 分钟指数退避（对齐 Magpie #3143 方向与本地 refresh_wait 阶梯）。
			return true, ue.RetryAfter
		default:
			return false, 0
		}
	}
	if errors.Is(err, context.Canceled) {
		return false, 0
	}
	var network net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &network) {
		return true, 0
	}
	return false, 0
}

// finishRefreshAfter records one completed refresh attempt and returns a delayed
// error for temporary failures. previous carries the shared wait step forward.
func (c *Client) finishRefreshAfter(key string, now time.Time, err error, previous time.Duration) error {
	temporary, retryAfter := temporaryRefreshFailure(err)
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	if c.refreshDelays == nil {
		c.refreshDelays = map[string]refreshDelay{}
	}
	d := c.refreshDelays[key]
	delete(c.refreshDelays, key)
	for k, v := range c.refreshDelays {
		if now.Sub(v.until) > refreshBackoffMax {
			delete(c.refreshDelays, k)
		}
	}
	if !temporary {
		return err
	}
	step := min(refreshBackoffMax, max(refreshBackoffBase, 2*max(d.step, previous)))
	// 指数上限仅约束本地等待，更长的有效 Retry-After 仍须遵守。
	wait := max(step, min(retryAfter, MaxRetryAfter))
	c.refreshDelays[key] = refreshDelay{until: now.Add(wait), step: step}
	return &delayedRefreshError{cause: err, wait: wait, step: step}
}
