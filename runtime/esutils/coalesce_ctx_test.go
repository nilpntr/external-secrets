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
	"testing"
	"time"
)

func TestRequestFreshnessContext(t *testing.T) {
	if _, _, ok := RequestFreshnessFromContext(context.Background()); ok {
		t.Fatal("expected ok=false for background context")
	}
	if _, _, ok := RequestFreshnessFromContext(nil); ok { //nolint:staticcheck // testing nil context guard
		t.Fatal("expected ok=false for nil context")
	}

	now := time.Now().UTC().Truncate(time.Millisecond)
	want := RequestFreshness{
		NotBefore:      now.Add(-2 * time.Second),
		MaxAge:         2 * time.Second,
		ReconcileStart: now,
	}
	tracker := &FetchTimestampTracker{}
	ctx := WithRequestFreshness(context.Background(), want, tracker)

	got, gotTracker, ok := RequestFreshnessFromContext(ctx)
	if !ok {
		t.Fatal("expected ok=true")
	}
	if got != want {
		t.Fatalf("freshness = %+v, want %+v", got, want)
	}
	if gotTracker != tracker {
		t.Fatal("tracker pointer mismatch")
	}
}

func TestFetchTimestampTrackerConcurrent(t *testing.T) {
	var nilTracker *FetchTimestampTracker
	nilTracker.Record(time.Now())
	if !nilTracker.Earliest().IsZero() {
		t.Fatal("nil tracker should return zero time")
	}

	base := time.Now().UTC()
	tracker := &FetchTimestampTracker{}
	tracker.Record(time.Time{})
	if !tracker.Earliest().IsZero() {
		t.Fatal("zero time should be ignored")
	}

	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func(offset int) {
			defer wg.Done()
			tracker.Record(base.Add(time.Duration(offset) * time.Millisecond))
		}(i)
	}
	wg.Wait()

	if got := tracker.Earliest(); !got.Equal(base) {
		t.Fatalf("Earliest() = %v, want %v", got, base)
	}
}
