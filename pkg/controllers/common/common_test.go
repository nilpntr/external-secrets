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

package ctrlcommon

import (
	"strconv"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// lastRetryDelay fails the given number of distinct items once, and returns the delay of the last one.
func lastRetryDelay(concurrent, items int) time.Duration {
	limiter := BuildControllerOptions(concurrent).RateLimiter
	var delay time.Duration
	for i := range items {
		delay = limiter.When(reconcile.Request{Name: strconv.Itoa(i)})
	}
	return delay
}

func TestBuildControllerOptionsRateLimiterScales(t *testing.T) {
	tests := []struct {
		name       string
		concurrent int
		items      int
		want       time.Duration
	}{
		{name: "burst floor", concurrent: 1, items: 500, want: time.Second},
		{name: "rate floor of 100/s", concurrent: 1, items: 500 + 1000, want: 10 * time.Second},
		{name: "invalid concurrency uses the floor", concurrent: -1, items: 500 + 1000, want: 10 * time.Second},
		{name: "scaled burst", concurrent: 20, items: 1000, want: time.Second},
		{name: "scaled rate of 500/s", concurrent: 20, items: 1000 + 5000, want: 10 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := lastRetryDelay(tt.concurrent, tt.items)
			// the bucket refills while the loop runs, so the delay can only be shorter.
			if got > tt.want || got < tt.want-2*time.Second {
				t.Errorf("delay = %v, want about %v", got, tt.want)
			}
		})
	}
}

func TestBuildRateLimiterBacksOffPerItem(t *testing.T) {
	limiter := BuildRateLimiter()
	item := reconcile.Request{Name: "es"}
	for _, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second} {
		if got := limiter.When(item); got != want {
			t.Fatalf("delay = %v, want %v", got, want)
		}
	}
	for range 20 {
		limiter.When(item)
	}
	if got := limiter.When(item); got != 7*time.Minute {
		t.Errorf("delay = %v, want the maximum of 7m", got)
	}
	limiter.Forget(item)
	if got := limiter.When(item); got != time.Second {
		t.Errorf("delay after Forget = %v, want 1s", got)
	}
}
