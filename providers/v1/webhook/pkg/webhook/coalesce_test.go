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

package webhook

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/runtime/esutils"
	"github.com/external-secrets/external-secrets/runtime/template/v2/sprig"
)

func TestWebhookTemplateLRUCache(t *testing.T) {
	cache := newWebhookTemplateLRU(3, 64)

	t1, err := cache.getOrParse("https://example.com/{{ .remoteRef.key }}")
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	t1Again, err := cache.getOrParse("https://example.com/{{ .remoteRef.key }}")
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if t1 != t1Again {
		t.Fatal("expected cache hit to return identical *template.Template pointer")
	}
	if cache.len() != 1 {
		t.Fatalf("cache len = %d, want 1", cache.len())
	}

	// Fill to capacity + evict least recently used.
	t2Src := "https://example.com/2/{{ .remoteRef.key }}"
	t3Src := "https://example.com/3/{{ .remoteRef.key }}"
	t4Src := "https://example.com/4/{{ .remoteRef.key }}"
	if _, err := cache.getOrParse(t2Src); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.getOrParse(t3Src); err != nil {
		t.Fatal(err)
	}
	// Touch t1 so t2 becomes LRU.
	if _, err := cache.getOrParse("https://example.com/{{ .remoteRef.key }}"); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.getOrParse(t4Src); err != nil {
		t.Fatal(err)
	}
	if cache.len() != 3 {
		t.Fatalf("cache len = %d, want 3", cache.len())
	}
	cache.mu.Lock()
	_, hasT1 := cache.entries["https://example.com/{{ .remoteRef.key }}"]
	_, hasT2 := cache.entries[t2Src]
	_, hasT3 := cache.entries[t3Src]
	_, hasT4 := cache.entries[t4Src]
	cache.mu.Unlock()
	if !hasT1 || hasT2 || !hasT3 || !hasT4 {
		t.Fatalf("unexpected LRU membership: hasT1=%v hasT2=%v hasT3=%v hasT4=%v", hasT1, hasT2, hasT3, hasT4)
	}

	// Oversized template skips cache but still parses and executes.
	oversized := "https://example.com/" + strings.Repeat("a", 80) + "/{{ .remoteRef.key }}"
	if _, err := cache.getOrParse(oversized); err != nil {
		t.Fatalf("oversized template should still parse: %v", err)
	}
	if cache.len() != 3 {
		t.Fatalf("oversized template must not be cached, len = %d", cache.len())
	}

	// Parse errors are never cached.
	if _, err := cache.getOrParse("{{ .unclosed"); err == nil {
		t.Fatal("expected parse error")
	}
	if cache.len() != 3 {
		t.Fatalf("parse error must not be cached, len = %d", cache.len())
	}
}

func TestExecuteTemplateCacheConcurrencyAndLimits(t *testing.T) {
	tmpl := "https://secrets.internal/v1/{{ .remoteRef.namespace }}/{{ .remoteRef.key | upper }}"
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 50 {
				key := fmt.Sprintf("k%d-%d", id, j)
				got, err := ExecuteTemplateString(tmpl, map[string]map[string]string{
					"remoteRef": {
						"namespace": "team-a",
						"key":       key,
					},
				})
				if err != nil {
					t.Errorf("unexpected error: %v", err)
					return
				}
				want := "https://secrets.internal/v1/team-a/" + strings.ToUpper(key)
				if got != want {
					t.Errorf("got %q, want %q", got, want)
					return
				}
			}
		}(i)
	}
	wg.Wait()

	// Oversized output must still be rejected via MaxGeneratedBytes enforcement.
	overLimit := fmt.Sprintf(`{{ repeat %d "x" }}`, sprig.MaxGeneratedBytes+1)
	if _, err := ExecuteTemplate(overLimit, nil); err == nil {
		t.Fatal("expected MaxGeneratedBytes error for cached template output")
	}
}

func TestCoalescerSharedHitSingleflightAndClone(t *testing.T) {
	var calls atomic.Int32
	gate := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		<-gate
		_, _ = w.Write([]byte(`{"secret":"shared-val"}`))
	}))
	defer srv.Close()

	c := newWebhookCoalescer(64, 1024*1024, 64*1024)
	wh := &Webhook{
		HTTP:             srv.Client(),
		StoreKind:        esv1.ClusterSecretStoreKind,
		ClusterScoped:    true,
		Namespace:        "ns-a",
		EnableCoalescing: true,
		coalescer:        c,
	}
	spec := &Spec{URL: srv.URL + "/secret/{{ .remoteRef.key }}"}
	ref := &esv1.ExternalSecretDataRemoteRef{Key: "shared/db-ca"}

	const callers = 16
	results := make([][]byte, callers)
	trackers := make([]*esutils.FetchTimestampTracker, callers)
	errs := make([]error, callers)

	var wg sync.WaitGroup
	for i := range callers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			start := time.Now()
			tr := &esutils.FetchTimestampTracker{}
			trackers[idx] = tr
			ctx := esutils.WithRequestFreshness(context.Background(), esutils.RequestFreshness{
				NotBefore:      start.Add(-2 * time.Second),
				MaxAge:         2 * time.Second,
				ReconcileStart: start,
			}, tr)
			results[idx], errs[idx] = wh.GetWebhookData(ctx, spec, ref)
		}(i)
	}

	// Wait until the single in-flight request reaches the server, then release it.
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	close(gate)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 backend call across %d concurrent callers, got %d", callers, got)
	}

	firstStart := trackers[0].Earliest()
	if firstStart.IsZero() {
		t.Fatal("expected non-zero recorded fetch timestamp")
	}
	for i := range callers {
		if errs[i] != nil {
			t.Fatalf("caller %d error: %v", i, errs[i])
		}
		if string(results[i]) != `{"secret":"shared-val"}` {
			t.Fatalf("caller %d got %q", i, results[i])
		}
		if !trackers[i].Earliest().Equal(firstStart) {
			t.Fatalf("caller %d tracker timestamp %v != leader %v", i, trackers[i].Earliest(), firstStart)
		}
	}

	// Mutating a returned slice must not corrupt cached bytes.
	results[0][0] = 'X'
	trHit := &esutils.FetchTimestampTracker{}
	hitCtx := esutils.WithRequestFreshness(context.Background(), esutils.RequestFreshness{
		NotBefore:      time.Now().Add(-2 * time.Second),
		MaxAge:         2 * time.Second,
		ReconcileStart: time.Now(),
	}, trHit)
	cached, err := wh.GetWebhookData(hitCtx, spec, ref)
	if err != nil {
		t.Fatalf("cache hit error: %v", err)
	}
	if string(cached) != `{"secret":"shared-val"}` {
		t.Fatalf("cached bytes were mutated: %q", cached)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected steady cache hit (1 total call), got %d", calls.Load())
	}
	if !trHit.Earliest().Equal(firstStart) {
		t.Fatalf("steady hit tracker timestamp %v != original %v", trHit.Earliest(), firstStart)
	}
}

func TestCoalescerForceSyncBypassAndRotation(t *testing.T) {
	var version atomic.Int32
	version.Store(1)
	var calls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = fmt.Fprintf(w, "v%d", version.Load())
	}))
	defer srv.Close()

	c := newWebhookCoalescer(64, 1024*1024, 64*1024)
	wh := &Webhook{
		HTTP:             srv.Client(),
		StoreKind:        esv1.SecretStoreKind,
		ClusterScoped:    false,
		Namespace:        "default",
		EnableCoalescing: true,
		coalescer:        c,
	}
	spec := &Spec{URL: srv.URL + "/key"}

	// Fill cache with v1.
	now := time.Now()
	ctx1 := esutils.WithRequestFreshness(context.Background(), esutils.RequestFreshness{
		NotBefore:      now.Add(-2 * time.Second),
		MaxAge:         2 * time.Second,
		ReconcileStart: now,
	}, nil)
	b1, err := wh.GetWebhookData(ctx1, spec, nil)
	if err != nil || string(b1) != "v1" {
		t.Fatalf("got %q, %v; want v1", b1, err)
	}

	// Rotate immediately after cache fill.
	version.Store(2)

	// Force-sync (MaxAge=0, NotBefore=start) must bypass cache and fetch v2 live.
	forceStart := time.Now()
	forceCtx := esutils.WithRequestFreshness(context.Background(), esutils.RequestFreshness{
		NotBefore:      forceStart,
		MaxAge:         0,
		ReconcileStart: forceStart,
	}, nil)
	b2, err := wh.GetWebhookData(forceCtx, spec, nil)
	if err != nil || string(b2) != "v2" {
		t.Fatalf("force sync got %q, %v; want v2", b2, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 backend calls, got %d", calls.Load())
	}

	// Subsequent periodic caller sees refreshed v2 from cache.
	later := time.Now()
	ctx3 := esutils.WithRequestFreshness(context.Background(), esutils.RequestFreshness{
		NotBefore:      later.Add(-2 * time.Second),
		MaxAge:         2 * time.Second,
		ReconcileStart: later,
	}, nil)
	b3, err := wh.GetWebhookData(ctx3, spec, nil)
	if err != nil || string(b3) != "v2" {
		t.Fatalf("post-rotation periodic got %q, %v; want v2", b3, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected post-rotation cache hit (2 total calls), got %d", calls.Load())
	}
}

func TestCoalescerErrorNeverCachedAndEpochPreventsStaleFill(t *testing.T) {
	c := newWebhookCoalescer(64, 1024*1024, 64*1024)
	wh := &Webhook{StoreKind: esv1.SecretStoreKind, Namespace: "ns"}
	key := c.computeKey(http.MethodGet, "https://example.com/s", nil, nil, wh, &Spec{})

	// 1. Seed cache with v1, then observe a 404 live error -> deletes cache entry.
	base := time.Now()
	c.now = func() time.Time { return base }
	b, _, err := c.do(context.Background(), key, esutils.RequestFreshness{
		NotBefore:      base.Add(-time.Second),
		MaxAge:         2 * time.Second,
		ReconcileStart: base,
	}, func() ([]byte, error) {
		return []byte("v1"), nil
	})
	if err != nil || string(b) != "v1" {
		t.Fatalf("seed failed: %q, %v", b, err)
	}

	// 404 live fetch clears cache and is never cached.
	startedAt, myEpoch := c.beginLive(key)
	c.finishLive(key, startedAt, myEpoch, nil, esv1.NoSecretError{})
	c.mu.Lock()
	_, stillCached := c.entries[key]
	c.mu.Unlock()
	if stillCached {
		t.Fatal("expected 404 error to delete cached entry")
	}

	// 2. Older in-flight 200 OK must NOT populate cache if a newer error bumps epoch.
	slowStarted := make(chan struct{})
	releaseSlow := make(chan struct{})
	slowDone := make(chan error, 1)
	go func() {
		_, _, err := c.do(context.Background(), key, esutils.RequestFreshness{
			NotBefore:      base.Add(-time.Second),
			MaxAge:         2 * time.Second,
			ReconcileStart: base,
		}, func() ([]byte, error) {
			close(slowStarted)
			<-releaseSlow
			return []byte("stale-v1"), nil
		})
		slowDone <- err
	}()
	<-slowStarted

	// Concurrent live 404 happens while slow 200 OK is still in flight.
	liveStart, liveEpoch := c.beginLive(key)
	c.finishLive(key, liveStart, liveEpoch, nil, esv1.NoSecretError{})

	// Now slow call finishes with stale 200 OK.
	close(releaseSlow)
	if err := <-slowDone; err != nil {
		t.Fatalf("slow call error: %v", err)
	}

	c.mu.Lock()
	_, populated := c.entries[key]
	activeLen := len(c.active)
	epochsLen := len(c.epochs)
	c.mu.Unlock()
	if populated {
		t.Fatal("stale in-flight 200 OK must not populate cache after error bumped epoch")
	}
	if activeLen != 0 || epochsLen != 0 {
		t.Fatalf("expected active/epochs maps cleaned up, got active=%d epochs=%d", activeLen, epochsLen)
	}
}

func TestCoalescerFollowerRetriesOnOlderInflightError(t *testing.T) {
	c := newWebhookCoalescer(64, 1024*1024, 64*1024)
	wh := &Webhook{StoreKind: esv1.ClusterSecretStoreKind, ClusterScoped: true}
	key := c.computeKey(http.MethodGet, "https://example.com/s", nil, nil, wh, &Spec{})

	t0 := time.Now()
	t1 := t0.Add(100 * time.Millisecond)

	var clockMu sync.Mutex
	curTime := t0
	c.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	leaderStarted := make(chan struct{})
	releaseLeader := make(chan struct{})
	leaderErrCh := make(chan error, 1)

	// Leader starts at t0 and fails.
	go func() {
		_, _, err := c.do(context.Background(), key, esutils.RequestFreshness{
			NotBefore:      t0.Add(-time.Second),
			MaxAge:         2 * time.Second,
			ReconcileStart: t0,
		}, func() ([]byte, error) {
			close(leaderStarted)
			<-releaseLeader
			return nil, errors.New("transient 500")
		})
		leaderErrCh <- err
	}()
	<-leaderStarted

	// Advance clock to t1; follower arrives with ReconcileStart=t1 and NotBefore=t1-2s (< t0).
	clockMu.Lock()
	curTime = t1
	clockMu.Unlock()

	var followerFetchCalls atomic.Int32
	followerDone := make(chan struct{})
	var followerBody []byte
	var followerErr error
	go func() {
		defer close(followerDone)
		followerBody, _, followerErr = c.do(context.Background(), key, esutils.RequestFreshness{
			NotBefore:      t1.Add(-2 * time.Second),
			MaxAge:         2 * time.Second,
			ReconcileStart: t1,
		}, func() ([]byte, error) {
			followerFetchCalls.Add(1)
			return []byte("fresh-ok"), nil
		})
	}()

	// Wait briefly for follower to attach to leader's in-flight call, then fail leader.
	time.Sleep(20 * time.Millisecond)
	close(releaseLeader)

	if err := <-leaderErrCh; err == nil {
		t.Fatal("expected leader to receive error")
	}
	<-followerDone
	if followerErr != nil {
		t.Fatalf("follower should have retried fresh instead of receiving pre-reconcile error, got %v", followerErr)
	}
	if string(followerBody) != "fresh-ok" {
		t.Fatalf("follower body = %q, want fresh-ok", followerBody)
	}
	if followerFetchCalls.Load() != 1 {
		t.Fatalf("expected follower to execute 1 fresh retry, got %d", followerFetchCalls.Load())
	}

	// Conversely, if a follower's ReconcileStart <= call.startedAt, it receives the error directly without retrying.
	c2 := newWebhookCoalescer(64, 1024*1024, 64*1024)
	c2.now = func() time.Time { return t1 }
	l2Started := make(chan struct{})
	l2Release := make(chan struct{})
	go func() {
		_, _, _ = c2.do(context.Background(), key, esutils.RequestFreshness{
			NotBefore:      t0,
			MaxAge:         2 * time.Second,
			ReconcileStart: t0,
		}, func() ([]byte, error) {
			close(l2Started)
			<-l2Release
			return nil, esv1.NoSecretError{}
		})
	}()
	<-l2Started
	var retryCalls atomic.Int32
	f2Done := make(chan error, 1)
	go func() {
		_, _, err := c2.do(context.Background(), key, esutils.RequestFreshness{
			NotBefore:      t0,
			MaxAge:         2 * time.Second,
			ReconcileStart: t0, // <= call.startedAt (t1)
		}, func() ([]byte, error) {
			retryCalls.Add(1)
			return []byte("should-not-run"), nil
		})
		f2Done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	close(l2Release)
	if err := <-f2Done; !errors.Is(err, esv1.NoSecretErr) {
		t.Fatalf("expected follower with ReconcileStart <= call.startedAt to receive NoSecretErr, got %v", err)
	}
	if retryCalls.Load() != 0 {
		t.Fatalf("expected 0 retries, got %d", retryCalls.Load())
	}
}

func TestCoalescerDetachedContextCancellation(t *testing.T) {
	reqReached := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		close(reqReached)
		select {
		case <-release:
			_, _ = w.Write([]byte("ok-after-leader-cancel"))
		case <-r.Context().Done():
			w.WriteHeader(http.StatusRequestTimeout)
		}
	}))
	defer srv.Close()

	c := newWebhookCoalescer(64, 1024*1024, 64*1024)
	wh := &Webhook{
		HTTP:             srv.Client(),
		StoreKind:        esv1.ClusterSecretStoreKind,
		ClusterScoped:    true,
		EnableCoalescing: true,
		coalescer:        c,
	}
	spec := &Spec{URL: srv.URL + "/slow"}

	start := time.Now()
	leaderCtx, cancelLeader := context.WithCancel(esutils.WithRequestFreshness(context.Background(), esutils.RequestFreshness{
		NotBefore:      start.Add(-2 * time.Second),
		MaxAge:         2 * time.Second,
		ReconcileStart: start,
	}, nil))
	defer cancelLeader()

	leaderErr := make(chan error, 1)
	go func() {
		_, err := wh.GetWebhookData(leaderCtx, spec, nil)
		leaderErr <- err
	}()
	<-reqReached

	followerCtx := esutils.WithRequestFreshness(context.Background(), esutils.RequestFreshness{
		NotBefore:      start.Add(-2 * time.Second),
		MaxAge:         2 * time.Second,
		ReconcileStart: start,
	}, nil)
	followerRes := make(chan []byte, 1)
	followerErr := make(chan error, 1)
	go func() {
		b, err := wh.GetWebhookData(followerCtx, spec, nil)
		followerRes <- b
		followerErr <- err
	}()

	time.Sleep(20 * time.Millisecond)
	cancelLeader()
	if err := <-leaderErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected leader context.Canceled, got %v", err)
	}

	close(release)
	if err := <-followerErr; err != nil {
		t.Fatalf("follower should succeed despite leader cancellation, got %v", err)
	}
	if got := string(<-followerRes); got != "ok-after-leader-cancel" {
		t.Fatalf("follower got %q", got)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 backend call, got %d", calls.Load())
	}
}

func TestCoalescerIsolationAndNonGETBypass(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		_, _ = fmt.Fprintf(w, "call=%d;auth=%s;ns=%s;method=%s", n, r.Header.Get("Authorization"), r.Header.Get("X-NS"), r.Method)
	}))
	defer srv.Close()

	c := newWebhookCoalescer(64, 1024*1024, 64*1024)
	mkCtx := func() context.Context {
		now := time.Now()
		return esutils.WithRequestFreshness(context.Background(), esutils.RequestFreshness{
			NotBefore:      now.Add(-2 * time.Second),
			MaxAge:         2 * time.Second,
			ReconcileStart: now,
		}, nil)
	}

	// 1. Namespaced SecretStore: different w.Namespace must NOT share cache even with identical URL/headers.
	whNS1 := &Webhook{HTTP: srv.Client(), StoreKind: esv1.SecretStoreKind, Namespace: "ns-1", ClusterScoped: false, EnableCoalescing: true, coalescer: c}
	whNS2 := &Webhook{HTTP: srv.Client(), StoreKind: esv1.SecretStoreKind, Namespace: "ns-2", ClusterScoped: false, EnableCoalescing: true, coalescer: c}
	specPlain := &Spec{URL: srv.URL + "/same"}

	b1, err := whNS1.GetWebhookData(mkCtx(), specPlain, nil)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := whNS2.GetWebhookData(mkCtx(), specPlain, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(b1, b2) {
		t.Fatalf("namespaced SecretStores must not share cache across namespaces: %q vs %q", b1, b2)
	}

	// 2. ClusterSecretStore with {{ .remoteRef.namespace }} in header isolates by rendered header!
	whCSS1 := &Webhook{HTTP: srv.Client(), StoreKind: esv1.ClusterSecretStoreKind, Namespace: "ns-1", ClusterScoped: true, EnableCoalescing: true, coalescer: c}
	whCSS2 := &Webhook{HTTP: srv.Client(), StoreKind: esv1.ClusterSecretStoreKind, Namespace: "ns-2", ClusterScoped: true, EnableCoalescing: true, coalescer: c}
	specWithNS := &Spec{
		URL:     srv.URL + "/css",
		Headers: map[string]string{"X-NS": "{{ .remoteRef.namespace }}"},
	}
	ref := &esv1.ExternalSecretDataRemoteRef{Key: "k"}
	c1, err := whCSS1.GetWebhookData(mkCtx(), specWithNS, ref)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := whCSS2.GetWebhookData(mkCtx(), specWithNS, ref)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(c1), "ns=ns-1") || !strings.Contains(string(c2), "ns=ns-2") {
		t.Fatalf("ClusterSecretStore with .remoteRef.namespace must stay isolated: %q vs %q", c1, c2)
	}

	// 3. ClusterSecretStore WITHOUT namespace reference shares across namespaces.
	specShared := &Spec{URL: srv.URL + "/shared"}
	s1, err := whCSS1.GetWebhookData(mkCtx(), specShared, ref)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := whCSS2.GetWebhookData(mkCtx(), specShared, ref)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s1, s2) {
		t.Fatalf("ClusterSecretStore shared request should coalesce: %q vs %q", s1, s2)
	}

	// 4. Auth token rotation changes HMAC key.
	specAuth1 := &Spec{URL: srv.URL + "/auth", Headers: map[string]string{"Authorization": "Bearer tok-1"}}
	specAuth2 := &Spec{URL: srv.URL + "/auth", Headers: map[string]string{"Authorization": "Bearer tok-2"}}
	a1, err := whCSS1.GetWebhookData(mkCtx(), specAuth1, nil)
	if err != nil {
		t.Fatal(err)
	}
	a2, err := whCSS1.GetWebhookData(mkCtx(), specAuth2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(a1), "tok-1") || !strings.Contains(string(a2), "tok-2") {
		t.Fatalf("auth token change must miss cache: %q vs %q", a1, a2)
	}

	// 5. CA bundle difference changes HMAC key.
	kCA1 := c.computeKey(http.MethodGet, srv.URL+"/ca", nil, nil, whCSS1, &Spec{CABundle: []byte("ca-1")})
	kCA2 := c.computeKey(http.MethodGet, srv.URL+"/ca", nil, nil, whCSS1, &Spec{CABundle: []byte("ca-2")})
	if kCA1 == kCA2 {
		t.Fatal("different CA bundles must produce different HMAC keys")
	}

	// 6. Non-GET methods NEVER coalesce.
	specPost := &Spec{Method: http.MethodPost, URL: srv.URL + "/post"}
	p1, err := whCSS1.GetWebhookData(mkCtx(), specPost, nil)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := whCSS1.GetWebhookData(mkCtx(), specPost, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(p1, p2) {
		t.Fatalf("POST requests must never coalesce: %q vs %q", p1, p2)
	}

	// 7. Default Webhook with EnableCoalescing=false (e.g. webhook generators) NEVER coalesces.
	whGen := &Webhook{HTTP: srv.Client(), StoreKind: esv1.SecretStoreKind, Namespace: "ns-1", EnableCoalescing: false, coalescer: c}
	g1, err := whGen.GetWebhookData(mkCtx(), &Spec{URL: srv.URL + "/gen"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	g2, err := whGen.GetWebhookData(mkCtx(), &Spec{URL: srv.URL + "/gen"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(g1, g2) {
		t.Fatalf("Webhook with EnableCoalescing=false (generators) must never coalesce: %q vs %q", g1, g2)
	}

	// 8. WithoutRequestFreshness clears freshness even when EnableCoalescing=true.
	strippedCtx := esutils.WithoutRequestFreshness(mkCtx())
	w1, err := whCSS1.GetWebhookData(strippedCtx, &Spec{URL: srv.URL + "/stripped"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	w2, err := whCSS1.GetWebhookData(strippedCtx, &Spec{URL: srv.URL + "/stripped"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(w1, w2) {
		t.Fatalf("WithoutRequestFreshness must disable coalescing: %q vs %q", w1, w2)
	}
}

func TestCoalescerByteCapEvictionAndStressRace(t *testing.T) {
	c := newWebhookCoalescer(100, 100, 60)
	wh := &Webhook{StoreKind: esv1.ClusterSecretStoreKind, ClusterScoped: true}
	now := time.Now()
	fresh := esutils.RequestFreshness{
		NotBefore:      now.Add(-time.Second),
		MaxAge:         2 * time.Second,
		ReconcileStart: now,
	}

	// Entry > maxEntryBytes (60) is returned but not cached.
	kBig := c.computeKey(http.MethodGet, "https://example.com/big", nil, nil, wh, &Spec{})
	b, _, err := c.do(context.Background(), kBig, fresh, func() ([]byte, error) {
		return bytes.Repeat([]byte("a"), 61), nil
	})
	if err != nil || len(b) != 61 {
		t.Fatalf("oversized response failed: len=%d err=%v", len(b), err)
	}
	c.mu.Lock()
	if c.lru.Len() != 0 || c.totalBytes != 0 {
		t.Fatalf("oversized response must not be cached: len=%d bytes=%d", c.lru.Len(), c.totalBytes)
	}
	c.mu.Unlock()

	// Insert three 40-byte entries under 100-byte total cap -> oldest evicted.
	for i := range 3 {
		k := c.computeKey(http.MethodGet, fmt.Sprintf("https://example.com/%d", i), nil, nil, wh, &Spec{})
		_, _, err := c.do(context.Background(), k, fresh, func() ([]byte, error) {
			return bytes.Repeat([]byte{byte('a' + i)}, 40), nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	c.mu.Lock()
	if c.totalBytes > 100 || c.lru.Len() != 2 {
		t.Fatalf("byte cap not enforced: len=%d totalBytes=%d", c.lru.Len(), c.totalBytes)
	}
	c.mu.Unlock()

	// 32-goroutine race stress test mixing hits, live fetches, errors, and cancellations.
	stress := newWebhookCoalescer(16, 1024, 128)
	var wg sync.WaitGroup
	for g := range 32 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 100 {
				k := stress.computeKey(http.MethodGet, fmt.Sprintf("https://example.com/k/%d", i%8), nil, nil, wh, &Spec{})
				start := time.Now()
				switch (id + i) % 5 {
				case 0:
					s, ep := stress.beginLive(k)
					stress.finishLive(k, s, ep, []byte("live"), nil)
				case 1:
					s, ep := stress.beginLive(k)
					stress.finishLive(k, s, ep, nil, esv1.NoSecretError{})
				case 2:
					ctx, cancel := context.WithCancel(context.Background())
					cancel()
					_, _, _ = stress.do(ctx, k, esutils.RequestFreshness{
						NotBefore:      start.Add(-time.Second),
						MaxAge:         2 * time.Second,
						ReconcileStart: start,
					}, func() ([]byte, error) {
						return []byte("val"), nil
					})
				default:
					_, _, _ = stress.do(context.Background(), k, esutils.RequestFreshness{
						NotBefore:      start.Add(-time.Second),
						MaxAge:         2 * time.Second,
						ReconcileStart: start,
					}, func() ([]byte, error) {
						if i%7 == 0 {
							return nil, errors.New("boom")
						}
						return []byte("val"), nil
					})
				}
			}
		}(g)
	}
	wg.Wait()
}
