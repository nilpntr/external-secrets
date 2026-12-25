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
	"sync"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/runtime/esutils"
)

func TestIsSecretValidRVMemoization(t *testing.T) {
	r := &Reconciler{}
	es := &esv1.ExternalSecret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "es-cache",
			Namespace: "default",
		},
		Spec: esv1.ExternalSecretSpec{
			Target: esv1.ExternalSecretTarget{
				CreationPolicy: esv1.CreatePolicyOwner,
			},
		},
	}
	esKey := types.NamespacedName{Namespace: es.Namespace, Name: es.Name}

	data := map[string][]byte{"k": []byte("v1")}
	hash := esutils.ObjectHash(data)
	sec := &v1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "sec",
			Namespace:       "default",
			UID:             "uid-1",
			ResourceVersion: "10",
			Labels:          map[string]string{esv1.LabelManaged: esv1.LabelManagedValue},
			Annotations:     map[string]string{esv1.AnnotationDataHash: hash},
		},
		Data: data,
	}

	// 1. First call validates via ObjectHash and populates cache.
	assert.True(t, r.isSecretValid(sec, es))
	cachedVal, ok := r.verifiedSecretHashes.Load(esKey)
	require.True(t, ok)
	assert.Equal(t, validSecretHash{uid: "uid-1", rv: "10", dataHash: hash}, cachedVal.(validSecretHash))

	// 2. Same (UID, RV, AnnotationDataHash) hits cache without recomputing ObjectHash.
	// Mutating Data in place without bumping RV proves ObjectHash was skipped.
	secSameRV := sec.DeepCopy()
	secSameRV.Data["k"] = []byte("in-memory-only")
	assert.True(t, r.isSecretValid(secSameRV, es))

	// 3. Bumping RV (as Kubernetes does on every mutation) misses cache, recomputes ObjectHash,
	// detects tampered data, and evicts the cache entry.
	secTampered := secSameRV.DeepCopy()
	secTampered.ResourceVersion = "11"
	assert.False(t, r.isSecretValid(secTampered, es))
	_, ok = r.verifiedSecretHashes.Load(esKey)
	assert.False(t, ok, "failed validation must evict cache entry")

	// 4. Repopulate with valid Secret, then change UID -> misses cache and recomputes.
	assert.True(t, r.isSecretValid(sec, es))
	secNewUID := sec.DeepCopy()
	secNewUID.UID = "uid-2"
	secNewUID.Data["k"] = []byte("tampered-new-uid")
	assert.False(t, r.isSecretValid(secNewUID, es))
	_, ok = r.verifiedSecretHashes.Load(esKey)
	assert.False(t, ok)

	// 5. Empty ResourceVersion is validated normally but never cached.
	secNoRV := sec.DeepCopy()
	secNoRV.ResourceVersion = ""
	assert.True(t, r.isSecretValid(secNoRV, es))
	_, ok = r.verifiedSecretHashes.Load(esKey)
	assert.False(t, ok, "empty RV must not be stored in cache")

	// 6. Missing UID evicts any cached entry and returns false.
	assert.True(t, r.isSecretValid(sec, es))
	assert.False(t, r.isSecretValid(&v1.Secret{}, es))
	_, ok = r.verifiedSecretHashes.Load(esKey)
	assert.False(t, ok)

	// 7. Missing managed label evicts cached entry and returns false.
	assert.True(t, r.isSecretValid(sec, es))
	secNoLabel := sec.DeepCopy()
	secNoLabel.Labels = nil
	assert.False(t, r.isSecretValid(secNoLabel, es))
	_, ok = r.verifiedSecretHashes.Load(esKey)
	assert.False(t, ok)

	// 8. Changed AnnotationDataHash misses cache.
	assert.True(t, r.isSecretValid(sec, es))
	secBadHash := sec.DeepCopy()
	secBadHash.Annotations[esv1.AnnotationDataHash] = "stale-hash"
	assert.False(t, r.isSecretValid(secBadHash, es))
	_, ok = r.verifiedSecretHashes.Load(esKey)
	assert.False(t, ok)
}

func TestIgnoreSelfCreatedSecretPredicate(t *testing.T) {
	s := newTestScheme(t)
	kube := fakeclient.NewClientBuilder().
		WithScheme(s).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if err := c.Create(ctx, obj, opts...); err != nil {
					return err
				}
				if sec, ok := obj.(*v1.Secret); ok {
					sec.UID = "sec-uid-1"
					sec.ResourceVersion = "42"
				}
				return nil
			},
		}).
		Build()

	r := &Reconciler{
		Client:   kube,
		Scheme:   s,
		Log:      logr.Discard(),
		recorder: record.NewFakeRecorder(10),
	}

	es := &esv1.ExternalSecret{
		ObjectMeta: metav1.ObjectMeta{Name: "es-cold", Namespace: "default"},
	}
	err := r.createSecret(t.Context(), func(_ context.Context, secret *v1.Secret) error {
		secret.Data["k"] = []byte("v")
		secret.Labels[esv1.LabelManaged] = esv1.LabelManagedValue
		secret.Annotations[esv1.AnnotationDataHash] = esutils.ObjectHash(secret.Data)
		return nil
	}, es, "target-sec")
	require.NoError(t, err)

	// 0. If a mutating webhook alters Data or omits the managed label on Create, CreateEvent is NOT suppressed.
	err = r.createSecret(t.Context(), func(_ context.Context, secret *v1.Secret) error {
		secret.Data["k"] = []byte("v")
		secret.Labels[esv1.LabelManaged] = esv1.LabelManagedValue
		secret.Annotations[esv1.AnnotationDataHash] = "mismatched-hash"
		return nil
	}, es, "mutated-sec")
	require.NoError(t, err)
	mutatedMeta := &metav1.PartialObjectMetadata{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "mutated-sec",
			Namespace:       "default",
			UID:             "sec-uid-1",
			ResourceVersion: "42",
		},
	}
	assert.True(t, r.ignoreSelfCreatedSecret().Create(event.CreateEvent{Object: mutatedMeta}), "mutated secret must not be suppressed")

	pred := r.ignoreSelfCreatedSecret()
	secMeta := &metav1.PartialObjectMetadata{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "target-sec",
			Namespace:       "default",
			UID:             "sec-uid-1",
			ResourceVersion: "42",
		},
	}

	// 1. Exact matching CreateEvent is suppressed ONCE and consumed.
	assert.False(t, pred.Create(event.CreateEvent{Object: secMeta}))
	// Second CreateEvent with the same metadata must NOT be suppressed.
	assert.True(t, pred.Create(event.CreateEvent{Object: secMeta}))

	// 2. Different UID is NEVER suppressed and clears stale entry.
	r.selfCreatedSecrets.Store(types.NamespacedName{Namespace: "default", Name: "target-sec"}, selfCreatedSecret{uid: "sec-uid-1", rv: "42"})
	otherUID := secMeta.DeepCopy()
	otherUID.UID = "sec-uid-2"
	assert.True(t, pred.Create(event.CreateEvent{Object: otherUID}))
	_, ok := r.selfCreatedSecrets.Load(types.NamespacedName{Namespace: "default", Name: "target-sec"})
	assert.False(t, ok, "stale entry must be cleaned up on mismatched CreateEvent")

	// 3. Different RV is NEVER suppressed.
	r.selfCreatedSecrets.Store(types.NamespacedName{Namespace: "default", Name: "target-sec"}, selfCreatedSecret{uid: "sec-uid-1", rv: "42"})
	otherRV := secMeta.DeepCopy()
	otherRV.ResourceVersion = "43"
	assert.True(t, pred.Create(event.CreateEvent{Object: otherRV}))

	// 4. UpdateEvent is NEVER suppressed and cleans up matching UID entry.
	r.selfCreatedSecrets.Store(types.NamespacedName{Namespace: "default", Name: "target-sec"}, selfCreatedSecret{uid: "sec-uid-1", rv: "42"})
	assert.True(t, pred.Update(event.UpdateEvent{ObjectOld: secMeta, ObjectNew: otherRV}))
	_, ok = r.selfCreatedSecrets.Load(types.NamespacedName{Namespace: "default", Name: "target-sec"})
	assert.False(t, ok)

	// 5. DeleteEvent is NEVER suppressed and cleans up matching UID entry.
	r.selfCreatedSecrets.Store(types.NamespacedName{Namespace: "default", Name: "target-sec"}, selfCreatedSecret{uid: "sec-uid-1", rv: "42"})
	assert.True(t, pred.Delete(event.DeleteEvent{Object: secMeta}))
	_, ok = r.selfCreatedSecrets.Load(types.NamespacedName{Namespace: "default", Name: "target-sec"})
	assert.False(t, ok)

	// 6. Concurrent CreateEvent calls under -race suppress at most once.
	r.selfCreatedSecrets.Store(types.NamespacedName{Namespace: "default", Name: "target-sec"}, selfCreatedSecret{uid: "sec-uid-1", rv: "42"})
	var wg sync.WaitGroup
	suppressed := make(chan bool, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			suppressed <- !pred.Create(event.CreateEvent{Object: secMeta})
		}()
	}
	wg.Wait()
	close(suppressed)
	suppressedCount := 0
	for s := range suppressed {
		if s {
			suppressedCount++
		}
	}
	assert.Equal(t, 1, suppressedCount, "exactly one concurrent CreateEvent should consume and suppress the entry")
}

func TestExternalSecretDeletionCleansUpFix5ACaches(t *testing.T) {
	s := newTestScheme(t)
	now := metav1.Now()
	es := &esv1.ExternalSecret{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "es-del",
			Namespace:         "default",
			Finalizers:        []string{ExternalSecretFinalizer},
			DeletionTimestamp: &now,
		},
		Spec: esv1.ExternalSecretSpec{
			Target: esv1.ExternalSecretTarget{
				Name:           "custom-secret-name",
				DeletionPolicy: esv1.DeletionPolicyRetain,
			},
		},
	}

	kube := fakeclient.NewClientBuilder().WithScheme(s).WithObjects(es).Build()
	r := &Reconciler{
		Client:       kube,
		SecretClient: kube,
		Scheme:       s,
		Log:          logr.Discard(),
		recorder:     record.NewFakeRecorder(10),
	}

	esKey := types.NamespacedName{Namespace: es.Namespace, Name: es.Name}
	secKey := types.NamespacedName{Namespace: es.Namespace, Name: "custom-secret-name"}
	r.verifiedSecretHashes.Store(esKey, validSecretHash{uid: "u1", rv: "1", dataHash: "h1"})
	r.selfCreatedSecrets.Store(secKey, selfCreatedSecret{uid: "u1", rv: "1"})

	_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: esKey})
	require.NoError(t, err)

	_, hasHash := r.verifiedSecretHashes.Load(esKey)
	_, hasSelf := r.selfCreatedSecrets.Load(secKey)
	assert.False(t, hasHash, "ES deletion must clean up verifiedSecretHashes")
	assert.False(t, hasSelf, "ES deletion must clean up selfCreatedSecrets for custom target secret name")
}
