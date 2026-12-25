/*
Copyright © The ESO Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package esutils

import (
	"context"
	"sync"
	"time"
)

// RequestFreshness specifies freshness bounds for cross-reconcile provider read coalescing.
// NotBefore is the earliest provider fetch start time whose response may be reused.
// MaxAge is the maximum age of a cached response (<= 0 disables reuse and forces a live fetch).
// ReconcileStart is when the calling reconcile began; an in-flight error from a fetch started
// before ReconcileStart must not be propagated to this caller.
type RequestFreshness struct {
	NotBefore      time.Time
	MaxAge         time.Duration
	ReconcileStart time.Time
}

// FetchTimestampTracker records the earliest provider fetch start time observed during
// a reconcile, so recorded refresh times never understate the staleness of coalesced data.
type FetchTimestampTracker struct {
	mu       sync.Mutex
	earliest time.Time
}

// Record notes that a provider response whose fetch started at startedAt was used.
func (t *FetchTimestampTracker) Record(startedAt time.Time) {
	if t == nil || startedAt.IsZero() {
		return
	}
	t.mu.Lock()
	if t.earliest.IsZero() || startedAt.Before(t.earliest) {
		t.earliest = startedAt
	}
	t.mu.Unlock()
}

// Earliest returns the earliest recorded fetch start time, or zero if none was recorded.
func (t *FetchTimestampTracker) Earliest() time.Time {
	if t == nil {
		return time.Time{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.earliest
}

type coalesceCtxKey struct{}

type coalesceContextValue struct {
	freshness RequestFreshness
	tracker   *FetchTimestampTracker
}

// WithRequestFreshness attaches provider read coalescing freshness bounds and an optional
// FetchTimestampTracker to ctx.
func WithRequestFreshness(ctx context.Context, freshness RequestFreshness, tracker *FetchTimestampTracker) context.Context {
	return context.WithValue(ctx, coalesceCtxKey{}, coalesceContextValue{
		freshness: freshness,
		tracker:   tracker,
	})
}

// WithoutRequestFreshness returns a derived context with any provider read coalescing
// freshness bounds cleared (used before invoking generators so generated values are never coalesced).
func WithoutRequestFreshness(ctx context.Context) context.Context {
	return context.WithValue(ctx, coalesceCtxKey{}, nil)
}

// RequestFreshnessFromContext retrieves the RequestFreshness and optional FetchTimestampTracker
// attached to ctx, if any.
func RequestFreshnessFromContext(ctx context.Context) (RequestFreshness, *FetchTimestampTracker, bool) {
	if ctx == nil {
		return RequestFreshness{}, nil, false
	}
	val, ok := ctx.Value(coalesceCtxKey{}).(coalesceContextValue)
	if !ok {
		return RequestFreshness{}, nil, false
	}
	return val.freshness, val.tracker, true
}
