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

package externalsecret

import (
	"context"
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/runtime/esutils"
)

func TestSecretsEqual(t *testing.T) {
	withData := func(data map[string][]byte) *v1.Secret {
		return &v1.Secret{Name: "s", Data: data}
	}
	base := func(mutate func(*v1.Secret)) *v1.Secret {
		s := &v1.Secret{
			Name: "s", Labels: map[string]string{"a": "b"},
			Data: map[string][]byte{"k": []byte("v")}, Type: v1.SecretTypeOpaque,
		}
		mutate(s)
		return s
	}
	same := func(*v1.Secret) {}

	tests := []struct {
		name string
		a, b *v1.Secret
		want bool
	}{
		{"both nil", nil, nil, true},
		{"one nil", nil, withData(nil), false},
		{"nil and empty data", withData(nil), withData(map[string][]byte{}), true},
		{"nil and empty value", withData(map[string][]byte{"k": nil}), withData(map[string][]byte{"k": {}}), true},
		{"missing key and nil value", withData(nil), withData(map[string][]byte{"k": nil}), false},
		{"different key with nil value", withData(map[string][]byte{"a": nil}), withData(map[string][]byte{"b": nil}), false},
		{"different value", withData(map[string][]byte{"k": {1}}), withData(map[string][]byte{"k": {2}}), false},
		{"extra key", withData(map[string][]byte{"k": {1}}), withData(map[string][]byte{"k": {1}, "l": {1}}), false},
		{"identical", base(same), base(same), true},
		{"labels", base(same), base(func(s *v1.Secret) { s.Labels["a"] = "c" }), false},
		{"nil and empty annotations", base(same), base(func(s *v1.Secret) { s.Annotations = map[string]string{} }), true},
		{"type", base(same), base(func(s *v1.Secret) { s.Type = v1.SecretTypeTLS }), false},
		{"immutable", base(same), base(func(s *v1.Secret) { s.Immutable = new(true) }), false},
		{"stringData", base(same), base(func(s *v1.Secret) { s.StringData = map[string]string{"x": "y"} }), false},
		{"finalizers", base(same), base(func(s *v1.Secret) { s.Finalizers = []string{"x"} }), false},
		{"type meta", base(same), base(func(s *v1.Secret) { s.Kind = "Secret" }), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, equality.Semantic.DeepEqual(tt.a, tt.b), "the test expectation must match Semantic.DeepEqual")

			var dataBefore map[string][]byte
			if tt.a != nil {
				dataBefore = maps.Clone(tt.a.Data)
			}
			assert.Equal(t, tt.want, secretsEqual(tt.a, tt.b))
			assert.Equal(t, tt.want, secretsEqual(tt.b, tt.a), "must be symmetric")
			if tt.a != nil {
				assert.Equal(t, dataBefore, tt.a.Data, "the arguments must not be modified")
			}
		})
	}
}

func TestUpdateSecretImmutable(t *testing.T) {
	setLabel := func(s *v1.Secret) { s.Labels = map[string]string{"new": "label"} }
	setData := func(s *v1.Secret) { s.Data["key"] = []byte("changed") }

	for _, tt := range []struct {
		name        string
		mutations   []func(*v1.Secret)
		wantMutated bool
		wantErr     error
		wantUpdates int
		wantLabel   string
		wantEvents  int
	}{
		{name: "nothing changed"},
		{name: "only metadata changed", mutations: []func(*v1.Secret){setLabel}, wantMutated: true, wantUpdates: 1, wantLabel: "label", wantEvents: 1},
		{name: "only data changed", mutations: []func(*v1.Secret){setData}, wantErr: ErrSecretImmutable},
		{name: "metadata and data changed", mutations: []func(*v1.Secret){setLabel, setData}, wantErr: ErrSecretImmutable, wantUpdates: 1, wantLabel: "label"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			target := secretTarget(nil)
			target.Immutable = new(true)
			updates := 0
			kube := fakeclient.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(target).
				WithInterceptorFuncs(interceptor.Funcs{
					Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
						updates++
						return c.Update(ctx, obj, opts...)
					},
				}).Build()
			recorder := record.NewFakeRecorder(10)
			r := &Reconciler{Client: kube, Scheme: scheme.Scheme, recorder: recorder}

			existing := &v1.Secret{}
			require.NoError(t, kube.Get(t.Context(), client.ObjectKeyFromObject(target), existing))
			mutated, err := r.updateSecret(t.Context(), logr.Discard(), existing, func(_ context.Context, s *v1.Secret) error {
				for _, mutate := range tt.mutations {
					mutate(s)
				}
				return nil
			}, deletionES(esv1.DeletionPolicyRetain, nil), target.Name)

			require.ErrorIs(t, err, tt.wantErr)
			assert.Equal(t, tt.wantMutated, mutated)
			assert.Equal(t, tt.wantUpdates, updates)
			assert.Len(t, recorder.Events, tt.wantEvents)

			live := &v1.Secret{}
			require.NoError(t, kube.Get(t.Context(), client.ObjectKeyFromObject(target), live))
			assert.Equal(t, tt.wantLabel, live.Labels["new"])
			assert.Equal(t, []byte("value"), live.Data["key"], "immutable data must never change")
		})
	}
}

func TestIndexSecretOwner(t *testing.T) {
	partial := func(labels map[string]string) *metav1.PartialObjectMetadata {
		return &metav1.PartialObjectMetadata{Labels: labels}
	}
	assert.Equal(t, []string{"hash"}, indexSecretOwner(partial(map[string]string{esv1.LabelOwner: "hash"})))
	assert.Empty(t, indexSecretOwner(partial(map[string]string{esv1.LabelOwner: ""})))
	assert.Empty(t, indexSecretOwner(partial(nil)))
}

func TestIgnoreInitialList(t *testing.T) {
	secret := &metav1.PartialObjectMetadata{}
	assert.False(t, ignoreInitialList.Create(event.CreateEvent{Object: secret, IsInInitialList: true}))
	assert.True(t, ignoreInitialList.Create(event.CreateEvent{Object: secret}))
	assert.True(t, ignoreInitialList.Update(event.UpdateEvent{ObjectOld: secret, ObjectNew: secret}))
	assert.True(t, ignoreInitialList.Delete(event.DeleteEvent{Object: secret}))
	assert.True(t, ignoreInitialList.Generic(event.GenericEvent{Object: secret}))
}

func TestShouldEnqueueOwnFinalizerUpdate(t *testing.T) {
	addOwn := func(es *esv1.ExternalSecret) { es.Finalizers = append(es.Finalizers, ExternalSecretFinalizer) }

	for _, tt := range []struct {
		name string
		old  []string
		new  func(*esv1.ExternalSecret)
		want bool
	}{
		{name: "own finalizer added", new: addOwn, want: false},
		{name: "own finalizer added to others", old: []string{"a"}, new: addOwn, want: false},
		{name: "own finalizer removed", old: []string{ExternalSecretFinalizer}, new: func(es *esv1.ExternalSecret) { es.Finalizers = nil }, want: true},
		{name: "other finalizer added", new: func(es *esv1.ExternalSecret) { es.Finalizers = []string{"a"} }, want: true},
		{name: "own and other finalizer added", new: func(es *esv1.ExternalSecret) { es.Finalizers = []string{"a"}; addOwn(es) }, want: true},
		{name: "own finalizer replaced another", old: []string{"a"}, new: func(es *esv1.ExternalSecret) { es.Finalizers = nil; addOwn(es) }, want: true},
		{name: "status changed too", new: func(es *esv1.ExternalSecret) { addOwn(es); es.Status.SyncedResourceVersion = "2" }, want: true},
		{name: "refresh time cleared too", new: func(es *esv1.ExternalSecret) { addOwn(es); es.Status.RefreshTime = metav1.Time{} }, want: true},
		{name: "generation changed too", new: func(es *esv1.ExternalSecret) { addOwn(es); es.Generation++ }, want: true},
		{name: "annotations changed too", new: func(es *esv1.ExternalSecret) { addOwn(es); es.Annotations = map[string]string{"force-sync": "1"} }, want: true},
		{name: "labels changed too", new: func(es *esv1.ExternalSecret) { addOwn(es); es.Labels = map[string]string{"a": "b"} }, want: true},
		{name: "deleted too", new: func(es *esv1.ExternalSecret) { addOwn(es); es.DeletionTimestamp = new(metav1.Now()) }, want: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			oldES := deletionES(esv1.DeletionPolicyRetain, nil)
			oldES.Finalizers = tt.old
			oldES.Status.RefreshTime = metav1.Now()
			newES := oldES.DeepCopy()
			tt.new(newES)
			assert.Equal(t, tt.want, shouldEnqueueExternalSecretUpdate(oldES, newES))
		})
	}
}

func TestGetRequeueResult(t *testing.T) {
	const interval = time.Hour
	windows := func(kind esv1.ExternalSecretSyncWindowKind, schedule string, d time.Duration) *esv1.ExternalSecretSyncWindows {
		return &esv1.ExternalSecretSyncWindows{Kind: kind, Windows: []esv1.ExternalSecretSyncWindowEntry{
			{Schedule: schedule, Duration: metav1.Duration{Duration: d}},
		}}
	}
	after := func(d time.Duration) ctrl.Result { return ctrl.Result{RequeueAfter: d} }
	immediately := ctrl.Result{Requeue: true}

	for _, tt := range []struct {
		name     string
		policy   esv1.ExternalSecretRefreshPolicy
		interval time.Duration
		// age is how long ago the last refresh was. Zero means never.
		age     time.Duration
		windows *esv1.ExternalSecretSyncWindows
		want    ctrl.Result
	}{
		{name: "periodic, never refreshed", interval: interval, want: after(interval)},
		{name: "periodic, not due", interval: interval, age: 20 * time.Minute, want: after(40 * time.Minute)},
		{name: "periodic, due", interval: interval, age: 2 * interval, want: immediately},
		{name: "periodic, in the future", interval: interval, age: -interval, want: immediately},
		{name: "periodic, no interval", age: interval, want: ctrl.Result{}},
		{name: "created once, not due", policy: esv1.RefreshPolicyCreatedOnce, interval: interval, age: 20 * time.Minute, want: after(40 * time.Minute)},
		{name: "created once, past the interval", policy: esv1.RefreshPolicyCreatedOnce, interval: interval, age: 2 * interval, want: after(interval)},
		{name: "created once, in the future", policy: esv1.RefreshPolicyCreatedOnce, interval: interval, age: -interval, want: after(interval)},
		{name: "created once, no interval", policy: esv1.RefreshPolicyCreatedOnce, age: interval, want: ctrl.Result{}},
		{name: "on change, past the interval", policy: esv1.RefreshPolicyOnChange, interval: interval, age: 2 * interval, want: after(interval)},
		{name: "on change, in the future", policy: esv1.RefreshPolicyOnChange, interval: interval, age: -interval, want: after(interval)},
		{name: "blocked by a deny window, capped", interval: interval, age: 2 * interval,
			windows: windows(esv1.SyncWindowDeny, "@yearly", 370*24*time.Hour), want: after(interval)},
		{name: "blocked by an allow window that never opens", interval: interval, age: 2 * interval,
			windows: windows(esv1.SyncWindowAllow, "0 0 30 2 *", time.Hour), want: after(interval)},
		{name: "blocked by an unparseable allow window", interval: interval, age: 2 * interval,
			windows: windows(esv1.SyncWindowAllow, "nope", time.Hour), want: after(interval)},
		{name: "due and no active deny window", interval: interval, age: 2 * interval,
			windows: windows(esv1.SyncWindowDeny, "0 0 30 2 *", time.Hour), want: immediately},
		{name: "not due while blocked", interval: interval, age: 20 * time.Minute,
			windows: windows(esv1.SyncWindowDeny, "@yearly", 370*24*time.Hour), want: after(40 * time.Minute)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			es := &esv1.ExternalSecret{Spec: esv1.ExternalSecretSpec{
				RefreshPolicy:   tt.policy,
				RefreshInterval: &metav1.Duration{Duration: tt.interval},
				SyncWindows:     tt.windows,
			}}
			if tt.age != 0 {
				es.Status.RefreshTime = metav1.NewTime(time.Now().Add(-tt.age))
			}
			got := (&Reconciler{}).getRequeueResult(es)
			assert.Equal(t, tt.want.Requeue, got.Requeue) //nolint:staticcheck // Requeue is what is tested here
			assert.InDelta(t, tt.want.RequeueAfter, got.RequeueAfter, float64(5*time.Second))
		})
	}
}

func TestUntilSyncWindowsChange(t *testing.T) {
	const fallback = 1000 * time.Hour
	day := func(hour, minute int) time.Time { return time.Date(2026, 6, 1, hour, minute, 0, 0, time.UTC) }
	window := func(schedule string, d time.Duration) esv1.ExternalSecretSyncWindowEntry {
		return esv1.ExternalSecretSyncWindowEntry{Schedule: schedule, Duration: metav1.Duration{Duration: d}}
	}

	for _, tt := range []struct {
		name    string
		kind    esv1.ExternalSecretSyncWindowKind
		windows []esv1.ExternalSecretSyncWindowEntry
		at      time.Time
		want    time.Duration
	}{
		{name: "allow opens next", kind: esv1.SyncWindowAllow, at: day(20, 30),
			windows: []esv1.ExternalSecretSyncWindowEntry{window("0 22 * * *", time.Hour)}, want: 90 * time.Minute},
		{name: "allow opens at the first of several", kind: esv1.SyncWindowAllow, at: day(20, 30),
			windows: []esv1.ExternalSecretSyncWindowEntry{window("0 22 * * *", time.Hour), window("bad", time.Hour), window("0 21 * * *", time.Hour)}, want: 30 * time.Minute},
		{name: "deny closes", kind: esv1.SyncWindowDeny, at: day(22, 30),
			windows: []esv1.ExternalSecretSyncWindowEntry{window("0 22 * * *", time.Hour)}, want: 30*time.Minute + time.Second},
		{name: "deny waits for the last active window", kind: esv1.SyncWindowDeny, at: day(22, 30),
			windows: []esv1.ExternalSecretSyncWindowEntry{window("0 22 * * *", time.Hour), window("0 21 * * *", 3*time.Hour), window("0 5 * * *", time.Hour)}, want: 90*time.Minute + time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			es := &esv1.ExternalSecret{Spec: esv1.ExternalSecretSpec{
				SyncWindows: &esv1.ExternalSecretSyncWindows{Kind: tt.kind, Windows: tt.windows},
			}}
			require.False(t, isPeriodicRefreshAllowedByWindows(es, tt.at), "the window must block")
			got := untilSyncWindowsChange(es, tt.at, fallback)
			assert.Equal(t, tt.want, got)
			assert.True(t, isPeriodicRefreshAllowedByWindows(es, tt.at.Add(got)), "a refresh must be allowed at the boundary")
			assert.False(t, isPeriodicRefreshAllowedByWindows(es, tt.at.Add(got-2*time.Second)), "a refresh must be blocked just before the boundary")
		})
	}

	t.Run("overlapping deny windows stay blocked at the boundary", func(t *testing.T) {
		es := &esv1.ExternalSecret{Spec: esv1.ExternalSecretSpec{SyncWindows: &esv1.ExternalSecretSyncWindows{
			Kind: esv1.SyncWindowDeny, Windows: []esv1.ExternalSecretSyncWindowEntry{window("0 * * * *", 90*time.Minute)},
		}}}
		at := day(12, 10)
		wait := untilSyncWindowsChange(es, at, fallback)
		assert.Equal(t, 20*time.Minute+time.Second, wait)
		assert.False(t, isPeriodicRefreshAllowedByWindows(es, at.Add(wait).Add(time.Millisecond)))
	})
}

// coalescingFixture is a synced ExternalSecret, whose refreshes are run and counted by hand.
type coalescingFixture struct {
	t             *testing.T
	r             *Reconciler
	kube          client.Client
	req           ctrl.Request
	statusWrites  int
	statusErr     error
	metadataErr   error
	providerCalls int
	value         []byte
	providerErr   error
}

const coalescingRefreshInterval = 10 * time.Second

func newCoalescingFixture(t *testing.T, flushInterval time.Duration) *coalescingFixture {
	t.Helper()
	require.NoError(t, esv1.AddToScheme(scheme.Scheme))
	es := deletionES(esv1.DeletionPolicyRetain, nil)
	es.Spec.RefreshInterval.Duration = coalescingRefreshInterval
	es.Generation = 1

	f := &coalescingFixture{t: t, req: ctrl.Request{Name: es.Name, Namespace: es.Namespace}, value: []byte("value")}
	f.kube = fakeclient.NewClientBuilder().WithScheme(scheme.Scheme).
		WithObjects(es, deletionStore()).
		WithStatusSubresource(&esv1.ExternalSecret{}).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, c client.Client, name string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				if f.statusErr != nil {
					return f.statusErr
				}
				f.statusWrites++
				return c.SubResource(name).Update(ctx, obj, opts...)
			},
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				// the fake client does not assign a UID, which the controller takes for a missing Secret.
				if secret, ok := obj.(*v1.Secret); ok {
					secret.UID = "secret-uid"
				}
				return c.Create(ctx, obj, opts...)
			},
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*metav1.PartialObjectMetadata); ok && f.metadataErr != nil {
					return f.metadataErr
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}).Build()

	fakeProvider.Reset()
	t.Cleanup(fakeProvider.Reset)
	fakeProvider.GetSecretFn = func(context.Context, esv1.ExternalSecretDataRemoteRef) ([]byte, error) {
		f.providerCalls++
		return f.value, f.providerErr
	}

	f.r = &Reconciler{
		Client: f.kube, SecretClient: f.kube, Scheme: scheme.Scheme,
		Log: logr.Discard(), recorder: record.NewFakeRecorder(1000),
		RequeueInterval: time.Hour, StatusRefreshFlushInterval: flushInterval,
	}

	f.reconcile(1, 1)
	require.NotEmpty(t, f.es().Status.SyncedResourceVersion)
	f.requireNoEntry()
	return f
}

func (f *coalescingFixture) es() *esv1.ExternalSecret {
	f.t.Helper()
	es := &esv1.ExternalSecret{}
	require.NoError(f.t, f.kube.Get(f.t.Context(), f.req.NamespacedName, es))
	return es
}

// reconcile runs one reconcile that must succeed, with the given number of provider calls and status writes.
func (f *coalescingFixture) reconcile(wantProviderCalls, wantStatusWrites int) ctrl.Result {
	f.t.Helper()
	f.providerCalls, f.statusWrites = 0, 0
	result, err := f.r.Reconcile(f.t.Context(), f.req)
	require.NoError(f.t, err)
	require.Equal(f.t, wantProviderCalls, f.providerCalls, "provider calls")
	require.Equal(f.t, wantStatusWrites, f.statusWrites, "status writes")
	return result
}

// persistRefreshTime moves the persisted refresh time into the past.
func (f *coalescingFixture) persistRefreshTime(age time.Duration) metav1.Time {
	f.t.Helper()
	es := f.es()
	es.Status.RefreshTime = metav1.NewTime(time.Now().Add(-age))
	require.NoError(f.t, f.kube.Status().Update(f.t.Context(), es))
	return f.es().Status.RefreshTime
}

func (f *coalescingFixture) entry() (unpersistedRefresh, bool) {
	value, ok := f.r.unpersistedRefreshes.Load(f.req.NamespacedName)
	if !ok {
		return unpersistedRefresh{}, false
	}
	return value.(unpersistedRefresh), true
}

func (f *coalescingFixture) requireNoEntry() {
	f.t.Helper()
	_, ok := f.entry()
	require.False(f.t, ok, "no unpersisted refresh may be remembered")
}

// ageEntry makes the refresh in memory due again.
func (f *coalescingFixture) ageEntry() {
	f.t.Helper()
	entry, ok := f.entry()
	require.True(f.t, ok)
	entry.lastRefreshTime = time.Now().Add(-coalescingRefreshInterval - time.Second)
	f.r.unpersistedRefreshes.Store(f.req.NamespacedName, entry)
}

// coalesce runs a refresh that is kept in memory, and returns the persisted refresh time.
func (f *coalescingFixture) coalesce() metav1.Time {
	f.t.Helper()
	persisted := f.persistRefreshTime(time.Minute)
	f.reconcile(1, 0)
	_, ok := f.entry()
	require.True(f.t, ok)
	return persisted
}

func (f *coalescingFixture) requirePersistedNow() {
	f.t.Helper()
	assert.WithinDuration(f.t, time.Now(), f.es().Status.RefreshTime.Time, 5*time.Second)
	f.requireNoEntry()
}

func TestCoalesceRefreshTime(t *testing.T) {
	const flush = 5 * time.Minute

	t.Run("keeps no-op refreshes in memory at the same cadence", func(t *testing.T) {
		f := newCoalescingFixture(t, flush)
		persisted := f.persistRefreshTime(time.Minute)

		result := f.reconcile(1, 0)
		assert.InDelta(t, coalescingRefreshInterval, result.RequeueAfter, float64(2*time.Second))
		assert.True(t, persisted.Equal(&f.es().Status.RefreshTime))

		// not due again yet
		result = f.reconcile(0, 0)
		assert.Positive(t, result.RequeueAfter)
		assert.LessOrEqual(t, result.RequeueAfter, coalescingRefreshInterval)

		f.ageEntry()
		f.reconcile(1, 0)
		assert.True(t, persisted.Equal(&f.es().Status.RefreshTime))
	})

	t.Run("disabled by default", func(t *testing.T) {
		f := newCoalescingFixture(t, 0)
		f.persistRefreshTime(time.Minute)
		f.reconcile(1, 1)
		f.requirePersistedNow()
	})

	t.Run("flushes a stale refresh time", func(t *testing.T) {
		f := newCoalescingFixture(t, flush)
		f.persistRefreshTime(flush + time.Second)
		f.reconcile(1, 1)
		f.requirePersistedNow()
	})

	t.Run("corrects a refresh time in the future", func(t *testing.T) {
		f := newCoalescingFixture(t, flush)
		f.persistRefreshTime(-time.Hour)
		f.reconcile(1, 1)
		f.requirePersistedNow()
	})

	t.Run("persists a forced sync", func(t *testing.T) {
		f := newCoalescingFixture(t, flush)
		f.coalesce()
		es := f.es()
		es.Annotations = map[string]string{"force-sync": "1"}
		require.NoError(t, f.kube.Update(t.Context(), es))
		f.reconcile(1, 1)
		f.requirePersistedNow()
	})

	t.Run("persists a spec change", func(t *testing.T) {
		f := newCoalescingFixture(t, flush)
		f.coalesce()
		es := f.es()
		es.Generation++
		require.NoError(t, f.kube.Update(t.Context(), es))
		before := es.Status.SyncedResourceVersion
		f.reconcile(1, 1)
		f.requirePersistedNow()
		assert.NotEqual(t, before, f.es().Status.SyncedResourceVersion)
	})

	t.Run("persists a changed provider value", func(t *testing.T) {
		f := newCoalescingFixture(t, flush)
		f.coalesce()
		f.ageEntry()
		f.value = []byte("rotated")
		f.reconcile(1, 1)
		f.requirePersistedNow()
		secret := &v1.Secret{}
		require.NoError(t, f.kube.Get(t.Context(), client.ObjectKey{Namespace: f.req.Namespace, Name: deletionTargetName}, secret))
		assert.Equal(t, []byte("rotated"), secret.Data["key"])
	})

	t.Run("persists a repaired target", func(t *testing.T) {
		f := newCoalescingFixture(t, flush)
		f.coalesce()
		secret := &v1.Secret{}
		key := client.ObjectKey{Namespace: f.req.Namespace, Name: deletionTargetName}
		require.NoError(t, f.kube.Get(t.Context(), key, secret))
		secret.Data["key"] = []byte("tampered")
		require.NoError(t, f.kube.Update(t.Context(), secret))
		f.reconcile(1, 1)
		f.requirePersistedNow()

		f.coalesce()
		require.NoError(t, f.kube.Get(t.Context(), key, secret))
		require.NoError(t, f.kube.Delete(t.Context(), secret))
		f.reconcile(1, 1)
		f.requirePersistedNow()
	})

	t.Run("persists after the refresh time was cleared", func(t *testing.T) {
		f := newCoalescingFixture(t, flush)
		f.coalesce()
		es := f.es()
		es.Status.RefreshTime = metav1.Time{}
		require.NoError(t, f.kube.Status().Update(t.Context(), es))
		f.reconcile(1, 1)
		f.requirePersistedNow()
	})

	t.Run("persists after a recreate the controller did not see", func(t *testing.T) {
		f := newCoalescingFixture(t, flush)
		f.coalesce()
		es := f.es()
		es.Finalizers = nil
		require.NoError(t, f.kube.Update(t.Context(), es))
		require.NoError(t, f.kube.Delete(t.Context(), es))
		recreated := deletionES(esv1.DeletionPolicyRetain, nil)
		recreated.UID = "recreated-uid"
		recreated.Generation = 1
		recreated.Spec.RefreshInterval.Duration = coalescingRefreshInterval
		require.NoError(t, f.kube.Create(t.Context(), recreated))
		f.reconcile(1, 1)
		f.requirePersistedNow()
	})

	t.Run("forgets on a provider error and persists the recovery", func(t *testing.T) {
		f := newCoalescingFixture(t, flush)
		f.coalesce()
		f.ageEntry()
		f.providerErr = errors.New("unavailable")
		_, err := f.r.Reconcile(t.Context(), f.req)
		require.Error(t, err)
		f.requireNoEntry()
		assert.Equal(t, v1.ConditionFalse, esv1.GetExternalSecretCondition(f.es().Status, esv1.ExternalSecretReady).Status)

		// the same error again changes no status, and still must not be taken for a refresh.
		_, err = f.r.Reconcile(t.Context(), f.req)
		require.Error(t, err)
		f.requireNoEntry()

		f.providerErr = nil
		f.reconcile(1, 1)
		f.requirePersistedNow()
	})

	t.Run("forgets on an error before the refresh", func(t *testing.T) {
		f := newCoalescingFixture(t, flush)
		f.coalesce()
		f.metadataErr = errors.New("unavailable")
		_, err := f.r.Reconcile(t.Context(), f.req)
		require.Error(t, err)
		f.requireNoEntry()
	})

	t.Run("forgets if the status write fails", func(t *testing.T) {
		f := newCoalescingFixture(t, flush)
		f.coalesce()
		f.ageEntry()
		f.value = []byte("rotated")
		f.statusErr = errors.New("unavailable")
		_, err := f.r.Reconcile(t.Context(), f.req)
		require.ErrorIs(t, err, f.statusErr)
		f.requireNoEntry()

		// the refresh time was never written, so the next reconcile refreshes again.
		f.statusErr = nil
		f.reconcile(1, 0)
	})

	t.Run("retries a failed flush", func(t *testing.T) {
		f := newCoalescingFixture(t, flush)
		f.persistRefreshTime(flush + time.Second)
		f.statusErr = errors.New("unavailable")
		_, err := f.r.Reconcile(t.Context(), f.req)
		require.ErrorIs(t, err, f.statusErr)
		f.requireNoEntry()
		f.statusErr = nil
		f.reconcile(1, 1)
		f.requirePersistedNow()
	})

	t.Run("forgets a deleted ExternalSecret", func(t *testing.T) {
		f := newCoalescingFixture(t, flush)
		f.coalesce()
		entry, _ := f.entry()
		require.NoError(t, f.kube.Delete(t.Context(), f.es()))
		f.reconcile(0, 0) // the finalizer keeps it until here
		f.requireNoEntry()

		f.r.unpersistedRefreshes.Store(f.req.NamespacedName, entry)
		f.reconcile(0, 0) // not found
		f.requireNoEntry()
	})

	t.Run("coalesces a retained Secret without provider data", func(t *testing.T) {
		f := newCoalescingFixture(t, flush)
		es := f.es()
		es.Spec.Data = nil
		es.Generation++
		require.NoError(t, f.kube.Update(t.Context(), es))
		f.reconcile(0, 1)
		require.Equal(t, msgSyncedRetain, esv1.GetExternalSecretCondition(f.es().Status, esv1.ExternalSecretReady).Message)

		f.persistRefreshTime(time.Minute)
		f.reconcile(0, 0)
		_, ok := f.entry()
		assert.True(t, ok)
	})
}

func TestLastRefreshTimeIgnoresMismatch(t *testing.T) {
	persisted := metav1.NewTime(time.Now().Add(-time.Minute).Truncate(time.Second))
	refreshed := time.Now()
	es := deletionES(esv1.DeletionPolicyRetain, nil)
	es.Status.RefreshTime = persisted
	es.Status.SyncedResourceVersion = "1-hash"
	key := client.ObjectKeyFromObject(es)

	for _, tt := range []struct {
		name   string
		mutate func(*Reconciler, *esv1.ExternalSecret, *unpersistedRefresh)
		want   time.Time
	}{
		{"match", func(*Reconciler, *esv1.ExternalSecret, *unpersistedRefresh) {}, refreshed},
		{"disabled", func(r *Reconciler, _ *esv1.ExternalSecret, _ *unpersistedRefresh) { r.StatusRefreshFlushInterval = 0 }, persisted.Time},
		{"uid", func(_ *Reconciler, es *esv1.ExternalSecret, _ *unpersistedRefresh) { es.UID = "other" }, persisted.Time},
		{"synced version", func(_ *Reconciler, es *esv1.ExternalSecret, _ *unpersistedRefresh) {
			es.Status.SyncedResourceVersion = "2-hash"
		}, persisted.Time},
		{"cleared refresh time", func(_ *Reconciler, es *esv1.ExternalSecret, _ *unpersistedRefresh) {
			es.Status.RefreshTime = metav1.Time{}
		}, time.Time{}},
		{"older than persisted", func(_ *Reconciler, _ *esv1.ExternalSecret, e *unpersistedRefresh) {
			e.lastRefreshTime = persisted.Add(-time.Second)
		}, persisted.Time},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := &Reconciler{StatusRefreshFlushInterval: 5 * time.Minute}
			es := es.DeepCopy()
			entry := unpersistedRefresh{uid: es.UID, syncedRV: "1-hash", persistedRefreshTime: persisted, lastRefreshTime: refreshed}
			tt.mutate(r, es, &entry)
			r.unpersistedRefreshes.Store(key, entry)
			assert.True(t, tt.want.Equal(r.lastRefreshTime(es).Time))
		})
	}
}

// secretWithOwnerLabel is a Secret an ExternalSecret with the given name could have left behind.
func secretWithOwnerLabel(name, namespace, esName string) *v1.Secret {
	return &v1.Secret{
		Name: name, Namespace: namespace,
		Labels: map[string]string{
			esv1.LabelManaged: esv1.LabelManagedValue,
			esv1.LabelOwner:   esutils.ObjectHash(namespace + "/" + esName),
		},
		OwnerReferences: []metav1.OwnerReference{
			esControllerRef(esName, esv1.SchemeGroupVersion.String(), "owner-uid"),
		},
	}
}
