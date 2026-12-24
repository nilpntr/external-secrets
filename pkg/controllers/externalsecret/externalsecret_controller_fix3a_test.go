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
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/pkg/controllers/secretstore"
	ctrlutil "github.com/external-secrets/external-secrets/pkg/controllers/util"
	"github.com/external-secrets/external-secrets/runtime/esutils"
)

type mockSecretsClient struct {
	fn func(ctx context.Context, ref esv1.ExternalSecretDataRemoteRef) ([]byte, error)
}

func (m *mockSecretsClient) GetSecret(ctx context.Context, ref esv1.ExternalSecretDataRemoteRef) ([]byte, error) {
	return m.fn(ctx, ref)
}
func (m *mockSecretsClient) PushSecret(context.Context, *v1.Secret, esv1.PushSecretData) error {
	return nil
}
func (m *mockSecretsClient) DeleteSecret(context.Context, esv1.PushSecretRemoteRef) error { return nil }
func (m *mockSecretsClient) SecretExists(context.Context, esv1.PushSecretRemoteRef) (bool, error) {
	return false, nil
}
func (m *mockSecretsClient) Validate() (esv1.ValidationResult, error) {
	return esv1.ValidationResultReady, nil
}
func (m *mockSecretsClient) GetSecretMap(context.Context, esv1.ExternalSecretDataRemoteRef) (map[string][]byte, error) {
	return nil, nil
}
func (m *mockSecretsClient) GetAllSecrets(context.Context, esv1.ExternalSecretFind) (map[string][]byte, error) {
	return nil, nil
}
func (m *mockSecretsClient) Close(context.Context) error { return nil }

type concurrentMockSecretsClient struct {
	mockSecretsClient
}

func (c *concurrentMockSecretsClient) SupportsConcurrentReads() bool { return true }

type mockProvider struct {
	newClient func() esv1.SecretsClient
}

func (m *mockProvider) NewClient(context.Context, esv1.GenericStore, client.Client, string) (esv1.SecretsClient, error) {
	return m.newClient(), nil
}
func (m *mockProvider) ValidateStore(esv1.GenericStore) (admission.Warnings, error) { return nil, nil }
func (m *mockProvider) Capabilities(esv1.GenericStore) esv1.SecretStoreFineCapabilities {
	return esv1.SecretStoreFineCapabilities{esv1.CapabilityGetSecret}
}

func newTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(s))
	require.NoError(t, esv1.AddToScheme(s))
	return s
}

func TestHandleAllSecretDataDedupParallelAndErrorOrdering(t *testing.T) {
	s := newTestScheme(t)
	store := &esv1.SecretStore{
		ObjectMeta: metav1.ObjectMeta{Name: "test-store", Namespace: "default"},
		Spec: esv1.SecretStoreSpec{
			Provider: &esv1.SecretStoreProvider{
				Fake: &esv1.FakeProvider{},
			},
		},
		Status: esv1.SecretStoreStatus{
			Conditions: []esv1.SecretStoreStatusCondition{{
				Type:   esv1.SecretStoreReady,
				Status: v1.ConditionTrue,
			}},
		},
	}

	// Register temporary provider override for Fake provider inside this subtest helper.
	runWithClient := func(t *testing.T, cl esv1.SecretsClient, es *esv1.ExternalSecret) (map[string][]byte, []string, error) {
		t.Helper()
		kube := fakeclient.NewClientBuilder().WithScheme(s).WithObjects(store).Build()
		rec := record.NewFakeRecorder(16)
		r := &Reconciler{
			Client:          kube,
			SecretClient:    kube,
			Log:             logr.Discard(),
			Scheme:          s,
			recorder:        rec,
			EnableFloodGate: false,
		}
		mgr := secretstore.NewManager(kube, "", false)
		// Prime mgr's client cache directly via GetFromStore using a custom provider?
		// Since secretstore.Manager resolves via esv1.GetProvider, test handleAllSecretData
		// with a real store registered under Fake by temporarily swapping the registered fake provider.
		origProv, ok := esv1.GetProviderByName("fake")
		require.True(t, ok)
		esv1.ForceRegister(&mockProvider{newClient: func() esv1.SecretsClient { return cl }}, &esv1.SecretStoreProvider{Fake: &esv1.FakeProvider{}}, esv1.MaintenanceStatusMaintained)
		t.Cleanup(func() {
			esv1.ForceRegister(origProv, &esv1.SecretStoreProvider{Fake: &esv1.FakeProvider{}}, esv1.MaintenanceStatusNotMaintained)
		})

		providerData := make(map[string][]byte)
		err := r.handleAllSecretData(context.Background(), es, providerData, mgr)
		close(rec.Events)
		var events []string
		for ev := range rec.Events {
			events = append(events, ev)
		}
		return providerData, events, err
	}

	t.Run("deduplicates identical refs and isolates decoded copies", func(t *testing.T) {
		var calls atomic.Int32
		encoded := base64.StdEncoding.EncodeToString([]byte("secret-value"))
		cl := &concurrentMockSecretsClient{
			mockSecretsClient: mockSecretsClient{
				fn: func(_ context.Context, ref esv1.ExternalSecretDataRemoteRef) ([]byte, error) {
					calls.Add(1)
					return []byte(encoded), nil
				},
			},
		}
		es := &esv1.ExternalSecret{
			ObjectMeta: metav1.ObjectMeta{Name: "es", Namespace: "default"},
			Spec: esv1.ExternalSecretSpec{
				SecretStoreRef: esv1.SecretStoreRef{Name: "test-store", Kind: esv1.SecretStoreKind},
				Data: []esv1.ExternalSecretData{
					{SecretKey: "raw", RemoteRef: esv1.ExternalSecretDataRemoteRef{Key: "shared-key", DecodingStrategy: esv1.ExternalSecretDecodeNone}},
					{SecretKey: "decoded", RemoteRef: esv1.ExternalSecretDataRemoteRef{Key: "shared-key", DecodingStrategy: esv1.ExternalSecretDecodeBase64}},
					{SecretKey: "raw2", RemoteRef: esv1.ExternalSecretDataRemoteRef{Key: "shared-key", DecodingStrategy: esv1.ExternalSecretDecodeNone}},
				},
			},
		}
		got, _, err := runWithClient(t, cl, es)
		require.NoError(t, err)
		assert.Equal(t, int32(1), calls.Load(), "duplicate remoteRef must be fetched only once")
		assert.Equal(t, encoded, string(got["raw"]))
		assert.Equal(t, "secret-value", string(got["decoded"]))
		assert.Equal(t, encoded, string(got["raw2"]))
		// Verify no slice aliasing between raw and raw2.
		got["raw"][0] = '!'
		assert.Equal(t, encoded, string(got["raw2"]))
	})

	t.Run("bounded parallel fetch respects concurrency cap of 4", func(t *testing.T) {
		var inFlight atomic.Int32
		var maxInFlight atomic.Int32
		cl := &concurrentMockSecretsClient{
			mockSecretsClient: mockSecretsClient{
				fn: func(_ context.Context, ref esv1.ExternalSecretDataRemoteRef) ([]byte, error) {
					cur := inFlight.Add(1)
					for {
						prev := maxInFlight.Load()
						if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
							break
						}
					}
					time.Sleep(20 * time.Millisecond)
					inFlight.Add(-1)
					return []byte("val-" + ref.Key), nil
				},
			},
		}
		var dataRefs []esv1.ExternalSecretData
		for i := range 8 {
			dataRefs = append(dataRefs, esv1.ExternalSecretData{
				SecretKey: fmt.Sprintf("s%d", i),
				RemoteRef: esv1.ExternalSecretDataRemoteRef{Key: fmt.Sprintf("k%d", i)},
			})
		}
		es := &esv1.ExternalSecret{
			ObjectMeta: metav1.ObjectMeta{Name: "es", Namespace: "default"},
			Spec: esv1.ExternalSecretSpec{
				SecretStoreRef: esv1.SecretStoreRef{Name: "test-store", Kind: esv1.SecretStoreKind},
				Data:           dataRefs,
			},
		}
		got, _, err := runWithClient(t, cl, es)
		require.NoError(t, err)
		assert.Len(t, got, 8)
		assert.GreaterOrEqual(t, maxInFlight.Load(), int32(2), "expected concurrent execution")
		assert.LessOrEqual(t, maxInFlight.Load(), int32(maxConcurrentSecretFetches), "concurrency must be bounded by 4")
	})

	t.Run("non-concurrent client runs strictly serially", func(t *testing.T) {
		var inFlight atomic.Int32
		var maxInFlight atomic.Int32
		cl := &mockSecretsClient{
			fn: func(_ context.Context, ref esv1.ExternalSecretDataRemoteRef) ([]byte, error) {
				cur := inFlight.Add(1)
				for {
					prev := maxInFlight.Load()
					if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(5 * time.Millisecond)
				inFlight.Add(-1)
				return []byte("v-" + ref.Key), nil
			},
		}
		es := &esv1.ExternalSecret{
			ObjectMeta: metav1.ObjectMeta{Name: "es", Namespace: "default"},
			Spec: esv1.ExternalSecretSpec{
				SecretStoreRef: esv1.SecretStoreRef{Name: "test-store", Kind: esv1.SecretStoreKind},
				Data: []esv1.ExternalSecretData{
					{SecretKey: "s0", RemoteRef: esv1.ExternalSecretDataRemoteRef{Key: "k0"}},
					{SecretKey: "s1", RemoteRef: esv1.ExternalSecretDataRemoteRef{Key: "k1"}},
					{SecretKey: "s2", RemoteRef: esv1.ExternalSecretDataRemoteRef{Key: "k2"}},
				},
			},
		}
		got, _, err := runWithClient(t, cl, es)
		require.NoError(t, err)
		assert.Len(t, got, 3)
		assert.Equal(t, int32(1), maxInFlight.Load(), "non-concurrent client must never be called concurrently")
	})

	t.Run("preserves lowest-index error ordering and NoSecretErr events", func(t *testing.T) {
		errFirst := errors.New("first error")
		errSecond := errors.New("second error")
		cl := &concurrentMockSecretsClient{
			mockSecretsClient: mockSecretsClient{
				fn: func(_ context.Context, ref esv1.ExternalSecretDataRemoteRef) ([]byte, error) {
					switch ref.Key {
					case "missing":
						return nil, esv1.NoSecretErr
					case "slow-err":
						time.Sleep(30 * time.Millisecond)
						return nil, errFirst
					case "fast-err":
						return nil, errSecond
					default:
						return []byte("ok"), nil
					}
				},
			},
		}
		es := &esv1.ExternalSecret{
			ObjectMeta: metav1.ObjectMeta{Name: "es", Namespace: "default"},
			Spec: esv1.ExternalSecretSpec{
				SecretStoreRef: esv1.SecretStoreRef{Name: "test-store", Kind: esv1.SecretStoreKind},
				Target:         esv1.ExternalSecretTarget{DeletionPolicy: esv1.DeletionPolicyDelete},
				Data: []esv1.ExternalSecretData{
					{SecretKey: "s0", RemoteRef: esv1.ExternalSecretDataRemoteRef{Key: "missing"}},
					{SecretKey: "s1", RemoteRef: esv1.ExternalSecretDataRemoteRef{Key: "slow-err"}},
					{SecretKey: "s2", RemoteRef: esv1.ExternalSecretDataRemoteRef{Key: "fast-err"}},
				},
			},
		}
		_, events, err := runWithClient(t, cl, es)
		require.Error(t, err)
		assert.ErrorIs(t, err, errFirst, "lowest-index error must win even if higher index failed faster")
		assert.Contains(t, err.Error(), "spec.data[1]")
		assert.Len(t, events, 1, "index 0 NoSecretErr should emit missing event before failing on index 1")
	})
}

func TestComputeProviderFetchFreshness(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	r := &Reconciler{
		ProviderCoalesceTTL: 2 * time.Second,
		RequeueInterval:     time.Hour,
	}

	baseES := func() *esv1.ExternalSecret {
		es := &esv1.ExternalSecret{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "es",
				Namespace:  "default",
				Generation: 1,
			},
			Spec: esv1.ExternalSecretSpec{
				RefreshInterval: &metav1.Duration{Duration: 10 * time.Second},
				RefreshPolicy:   esv1.RefreshPolicyPeriodic,
			},
		}
		es.Status.SyncedResourceVersion = ctrlutil.GetResourceVersion(es.ObjectMeta)
		es.Status.Conditions = []esv1.ExternalSecretStatusCondition{{
			Type:   esv1.ExternalSecretReady,
			Status: v1.ConditionTrue,
		}}
		return es
	}

	// Steady periodic refresh coalesces with min(TTL, refreshInterval/5) = 2s.
	f := r.computeProviderFetchFreshness(baseES(), true, true, now)
	assert.Equal(t, 2*time.Second, f.MaxAge)
	assert.Equal(t, now.Add(-2*time.Second), f.NotBefore)

	// Short refreshInterval clamps window to refreshInterval/5.
	shortES := baseES()
	shortES.Spec.RefreshInterval = &metav1.Duration{Duration: 5 * time.Second}
	f = r.computeProviderFetchFreshness(shortES, true, true, now)
	assert.Equal(t, time.Second, f.MaxAge)
	assert.Equal(t, now.Add(-time.Second), f.NotBefore)

	// Brand-new ES cold sync (SyncedResourceVersion == "", target missing) CAN coalesce.
	coldES := baseES()
	coldES.Status.SyncedResourceVersion = ""
	coldES.Status.Conditions = nil
	f = r.computeProviderFetchFreshness(coldES, false, false, now)
	assert.Equal(t, 2*time.Second, f.MaxAge)
	assert.Equal(t, now.Add(-2*time.Second), f.NotBefore)

	// Already-synced ES whose target was deleted -> live fetch.
	f = r.computeProviderFetchFreshness(baseES(), false, false, now)
	assert.Equal(t, time.Duration(0), f.MaxAge)
	assert.Equal(t, now, f.NotBefore)

	// Spec change / force-sync annotation -> live fetch.
	forcedES := baseES()
	forcedES.Annotations = map[string]string{"force-sync": "123"}
	f = r.computeProviderFetchFreshness(forcedES, true, true, now)
	assert.Equal(t, time.Duration(0), f.MaxAge)
	assert.Equal(t, now, f.NotBefore)

	// Ready=False retry -> live fetch.
	errES := baseES()
	errES.Status.Conditions[0].Status = v1.ConditionFalse
	f = r.computeProviderFetchFreshness(errES, true, true, now)
	assert.Equal(t, time.Duration(0), f.MaxAge)

	// RefreshInterval == 0 -> live fetch.
	zeroES := baseES()
	zeroES.Spec.RefreshInterval = &metav1.Duration{Duration: 0}
	f = r.computeProviderFetchFreshness(zeroES, true, true, now)
	assert.Equal(t, time.Duration(0), f.MaxAge)

	// CreatedOnce / OnChange -> live fetch.
	for _, policy := range []esv1.ExternalSecretRefreshPolicy{esv1.RefreshPolicyCreatedOnce, esv1.RefreshPolicyOnChange} {
		pES := baseES()
		pES.Spec.RefreshPolicy = policy
		f = r.computeProviderFetchFreshness(pES, true, true, now)
		assert.Equal(t, time.Duration(0), f.MaxAge, "policy %s must fetch live", policy)
	}

	// effectiveRefreshTime uses earlier coalesced fetch timestamp.
	tr := &esutils.FetchTimestampTracker{}
	earlier := now.Add(-1500 * time.Millisecond)
	tr.Record(earlier)
	assert.Equal(t, earlier, effectiveRefreshTime(now, tr))
	assert.Equal(t, now, effectiveRefreshTime(now, &esutils.FetchTimestampTracker{}))
}

func TestTemplateIsDeterministic(t *testing.T) {
	assert.True(t, templateIsDeterministic(nil))
	assert.True(t, templateIsDeterministic(&esv1.ExternalSecretTemplate{
		Data: map[string]string{
			"k": `{{ .user }}:{{ .pass | b64enc | upper }}`,
		},
		Metadata: esv1.ExternalSecretTemplateMetadata{
			Labels:      map[string]string{"env": "{{ .env }}"},
			Annotations: map[string]string{"sha": "{{ .val | sha256sum }}"},
		},
	}))

	// TemplateFrom is always non-deterministic.
	assert.False(t, templateIsDeterministic(&esv1.ExternalSecretTemplate{
		TemplateFrom: []esv1.TemplateFrom{{Literal: new("hello")}},
	}))

	// Non-deterministic functions in Data, Labels, or Annotations.
	for _, fn := range []string{
		"{{ uuidv4 }}",
		"{{ now }}",
		`{{ randAlphaNum 16 }}`,
		`{{ date "2006-01-02" .t }}`,
		`{{ date_in_zone "2006" .t "UTC" }}`,
		`{{ shuffle .s }}`,
		`{{ bcrypt .pass }}`,
		`{{ genPrivateKey "ecdsa" }}`,
		`{{ pemToPkcs12 .cert .key }}`,
	} {
		assert.False(t, templateIsDeterministic(&esv1.ExternalSecretTemplate{
			Data: map[string]string{"k": fn},
		}), "expected non-deterministic for data template %q", fn)
		assert.False(t, templateIsDeterministic(&esv1.ExternalSecretTemplate{
			Metadata: esv1.ExternalSecretTemplateMetadata{
				Annotations: map[string]string{"a": fn},
			},
		}), "expected non-deterministic for annotation template %q", fn)
	}
}

func TestNoOpUpdateSecretFastPath(t *testing.T) {
	s := newTestScheme(t)

	var providerMu sync.Mutex
	providerVal := "v1"
	var providerErr error

	origProv, ok := esv1.GetProviderByName("fake")
	require.True(t, ok)
	esv1.ForceRegister(&mockProvider{newClient: func() esv1.SecretsClient {
		return &concurrentMockSecretsClient{
			mockSecretsClient: mockSecretsClient{
				fn: func(_ context.Context, ref esv1.ExternalSecretDataRemoteRef) ([]byte, error) {
					providerMu.Lock()
					defer providerMu.Unlock()
					if providerErr != nil {
						return nil, providerErr
					}
					return []byte(providerVal), nil
				},
			},
		}
	}}, &esv1.SecretStoreProvider{Fake: &esv1.FakeProvider{}}, esv1.MaintenanceStatusMaintained)
	t.Cleanup(func() {
		esv1.ForceRegister(origProv, &esv1.SecretStoreProvider{Fake: &esv1.FakeProvider{}}, esv1.MaintenanceStatusNotMaintained)
	})

	store := &esv1.SecretStore{
		ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "default"},
		Spec: esv1.SecretStoreSpec{
			Provider: &esv1.SecretStoreProvider{Fake: &esv1.FakeProvider{}},
		},
	}

	es := &esv1.ExternalSecret{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "es-noop",
			Namespace:  "default",
			UID:        types.UID("es-uid-1"),
			Generation: 1,
			Finalizers: []string{ExternalSecretFinalizer},
		},
		Spec: esv1.ExternalSecretSpec{
			RefreshInterval: &metav1.Duration{Duration: time.Millisecond},
			SecretStoreRef:  esv1.SecretStoreRef{Name: "s", Kind: esv1.SecretStoreKind},
			Target: esv1.ExternalSecretTarget{
				Name:           "target-secret",
				CreationPolicy: esv1.CreatePolicyOwner,
			},
			Data: []esv1.ExternalSecretData{{
				SecretKey: "k",
				RemoteRef: esv1.ExternalSecretDataRemoteRef{Key: "remote-k"},
			}},
		},
	}

	var secretUpdates atomic.Int32
	var secretCreates atomic.Int32
	kube := fakeclient.NewClientBuilder().
		WithScheme(s).
		WithStatusSubresource(&esv1.ExternalSecret{}).
		WithObjects(store, es).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if sec, ok := obj.(*v1.Secret); ok {
					secretCreates.Add(1)
					if sec.UID == "" {
						sec.UID = types.UID("sec-uid-1")
					}
				}
				return c.Create(ctx, obj, opts...)
			},
			Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
				if _, ok := obj.(*v1.Secret); ok {
					secretUpdates.Add(1)
				}
				return c.Update(ctx, obj, opts...)
			},
		}).
		Build()

	r := &Reconciler{
		Client:                     kube,
		SecretClient:               kube,
		Log:                        logr.Discard(),
		Scheme:                     s,
		RequeueInterval:            time.Hour,
		StatusRefreshFlushInterval: time.Hour,
		recorder:                   record.NewFakeRecorder(32),
	}

	key := types.NamespacedName{Name: es.Name, Namespace: es.Namespace}
	reconcileOnce := func() {
		t.Helper()
		time.Sleep(3 * time.Millisecond)
		_, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key})
		require.NoError(t, err)
	}

	// 1. Cold sync creates Secret; snapshot is NOT stored on mutating reconcile.
	reconcileOnce()
	assert.Equal(t, int32(1), secretCreates.Load())
	assert.Equal(t, int32(0), secretUpdates.Load())
	_, hasSnap := r.noOpSnapshots.Load(key)
	assert.False(t, hasSnap, "mutating cold sync must not populate noOpSnapshots")

	// 2. First steady refresh runs updateSecret (no-op) and populates noOpSnapshots.
	reconcileOnce()
	assert.Equal(t, int32(0), secretUpdates.Load())
	snapVal, hasSnap := r.noOpSnapshots.Load(key)
	require.True(t, hasSnap, "unchanged steady refresh must populate noOpSnapshots")
	snap1 := snapVal.(noOpSnapshot)

	// 3. Second steady refresh hits fast path and skips updateSecret.
	reconcileOnce()
	assert.Equal(t, int32(0), secretUpdates.Load())
	snapVal2, hasSnap2 := r.noOpSnapshots.Load(key)
	require.True(t, hasSnap2)
	assert.Equal(t, snap1, snapVal2.(noOpSnapshot))

	// 4. Provider data change misses snapshot and updates Secret.
	providerMu.Lock()
	providerVal = "v2"
	providerMu.Unlock()
	reconcileOnce()
	assert.Equal(t, int32(1), secretUpdates.Load())
	var sec v1.Secret
	require.NoError(t, kube.Get(context.Background(), types.NamespacedName{Name: "target-secret", Namespace: "default"}, &sec))
	assert.Equal(t, "v2", string(sec.Data["k"]))

	// Repopulate snapshot on next steady refresh.
	reconcileOnce()
	_, hasSnap = r.noOpSnapshots.Load(key)
	require.True(t, hasSnap)

	// 5. External edit on target Secret changes secretRV -> misses snapshot and repairs Secret.
	require.NoError(t, kube.Get(context.Background(), types.NamespacedName{Name: "target-secret", Namespace: "default"}, &sec))
	sec.Data["k"] = []byte("tampered")
	require.NoError(t, kube.Update(context.Background(), &sec))
	updatesBeforeRepair := secretUpdates.Load()
	reconcileOnce()
	assert.Equal(t, updatesBeforeRepair+1, secretUpdates.Load())
	require.NoError(t, kube.Get(context.Background(), types.NamespacedName{Name: "target-secret", Namespace: "default"}, &sec))
	assert.Equal(t, "v2", string(sec.Data["k"]))

	// Repopulate snapshot.
	reconcileOnce()
	_, hasSnap = r.noOpSnapshots.Load(key)
	require.True(t, hasSnap)

	// 6. ES label/annotation change changes currentRV -> misses snapshot and propagates label to Secret.
	var curES esv1.ExternalSecret
	require.NoError(t, kube.Get(context.Background(), key, &curES))
	curES.Labels = map[string]string{"team": "platform"}
	require.NoError(t, kube.Update(context.Background(), &curES))
	updatesBeforeLabel := secretUpdates.Load()
	reconcileOnce()
	assert.Equal(t, updatesBeforeLabel+1, secretUpdates.Load())
	require.NoError(t, kube.Get(context.Background(), types.NamespacedName{Name: "target-secret", Namespace: "default"}, &sec))
	assert.Equal(t, "platform", sec.Labels["team"])

	// Repopulate snapshot.
	reconcileOnce()
	_, hasSnap = r.noOpSnapshots.Load(key)
	require.True(t, hasSnap)

	// 7. Non-deterministic template (`uuidv4`) never stores snapshot and updates every refresh.
	require.NoError(t, kube.Get(context.Background(), key, &curES))
	curES.Generation++
	curES.Spec.Target.Template = &esv1.ExternalSecretTemplate{
		EngineVersion: esv1.TemplateEngineV2,
		Data:          map[string]string{"id": "{{ uuidv4 }}"},
	}
	require.NoError(t, kube.Update(context.Background(), &curES))
	updatesBeforeUUID := secretUpdates.Load()
	reconcileOnce()
	reconcileOnce()
	assert.GreaterOrEqual(t, secretUpdates.Load(), updatesBeforeUUID+2, "non-deterministic template must re-render every refresh")
	_, hasSnap = r.noOpSnapshots.Load(key)
	assert.False(t, hasSnap)

	// 8. Clear template back to nil, repopulate snapshot, then verify provider error clears snapshot.
	require.NoError(t, kube.Get(context.Background(), key, &curES))
	curES.Generation++
	curES.Spec.Target.Template = nil
	require.NoError(t, kube.Update(context.Background(), &curES))
	reconcileOnce()
	reconcileOnce()
	_, hasSnap = r.noOpSnapshots.Load(key)
	require.True(t, hasSnap)

	providerMu.Lock()
	providerErr = errors.New("provider down")
	providerMu.Unlock()
	time.Sleep(3 * time.Millisecond)
	_, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key})
	require.Error(t, err)
	_, hasSnap = r.noOpSnapshots.Load(key)
	assert.False(t, hasSnap, "error must clear noOpSnapshots")

	// 9. Recover, repopulate snapshot, then NotFound clears snapshot.
	providerMu.Lock()
	providerErr = nil
	providerMu.Unlock()
	reconcileOnce()
	reconcileOnce()
	_, hasSnap = r.noOpSnapshots.Load(key)
	require.True(t, hasSnap)

	require.NoError(t, kube.Get(context.Background(), key, &curES))
	curES.Finalizers = nil
	require.NoError(t, kube.Update(context.Background(), &curES))
	require.NoError(t, kube.Delete(context.Background(), &curES))
	_, err = r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key})
	require.NoError(t, err)
	_, hasSnap = r.noOpSnapshots.Load(key)
	assert.False(t, hasSnap, "NotFound must clear noOpSnapshots")
}
