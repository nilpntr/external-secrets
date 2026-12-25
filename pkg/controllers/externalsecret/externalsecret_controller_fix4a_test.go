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
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	genv1alpha1 "github.com/external-secrets/external-secrets/apis/generators/v1alpha1"
	"github.com/external-secrets/external-secrets/pkg/controllers/externalsecret/esmetrics"
	"github.com/external-secrets/external-secrets/runtime/esutils"
	"github.com/external-secrets/external-secrets/runtime/statemanager"
)

// syncSeries returns the names of the sync metrics that have a series for the ExternalSecret.
// It collects them, because With() would create the series.
func syncSeries(t *testing.T, key client.ObjectKey) []string {
	t.Helper()
	found := []string{}
	for metric, collector := range map[string]prometheus.Collector{
		esmetrics.SyncCallsKey:                       esmetrics.GetCounterVec(esmetrics.SyncCallsKey),
		esmetrics.SyncCallsErrorKey:                  esmetrics.GetCounterVec(esmetrics.SyncCallsErrorKey),
		esmetrics.ExternalSecretReconcileDurationKey: esmetrics.GetGaugeVec(esmetrics.ExternalSecretReconcileDurationKey),
	} {
		reg := prometheus.NewRegistry()
		require.NoError(t, reg.Register(collector))
		families, err := reg.Gather()
		require.NoError(t, err)
		for _, family := range families {
			for _, m := range family.GetMetric() {
				labels := map[string]string{}
				for _, l := range m.GetLabel() {
					labels[l.GetName()] = l.GetValue()
				}
				if labels["name"] == key.Name && labels["namespace"] == key.Namespace {
					found = append(found, metric)
				}
			}
		}
	}
	return found
}

func TestDeletedExternalSecretHasNoSyncSeries(t *testing.T) {
	f := newCoalescingFixture(t, 0)

	// a failed sync, so that there is an error series too
	f.persistRefreshTime(time.Hour)
	f.providerErr = errors.New("provider is down")
	_, err := f.r.Reconcile(t.Context(), f.req)
	require.Error(t, err)
	all := []string{esmetrics.SyncCallsKey, esmetrics.SyncCallsErrorKey, esmetrics.ExternalSecretReconcileDurationKey}
	require.ElementsMatch(t, all, syncSeries(t, f.req.NamespacedName))

	// the first reconcile removes the finalizer, the others find nothing.
	require.NoError(t, f.kube.Delete(t.Context(), f.es()))
	_, err = f.r.Reconcile(t.Context(), f.req)
	require.NoError(t, err)
	require.NotEmpty(t, syncSeries(t, f.req.NamespacedName))
	for range 2 {
		_, err = f.r.Reconcile(t.Context(), f.req)
		require.NoError(t, err)
		assert.Empty(t, syncSeries(t, f.req.NamespacedName))
	}
}

func TestUpdateSecretSendsNoManagedFields(t *testing.T) {
	for name, immutable := range map[string]bool{"mutable": false, "immutable": true} {
		t.Run(name, func(t *testing.T) {
			existing := &v1.Secret{
				Name: "secret", Namespace: "ns", UID: "uid", Immutable: &immutable,
				ManagedFields: []metav1.ManagedFieldsEntry{{Manager: fqdnFor("es"), Operation: metav1.ManagedFieldsOperationUpdate}},
			}
			var sent []*v1.Secret
			kube := fakeclient.NewClientBuilder().WithScheme(scheme.Scheme).WithInterceptorFuncs(interceptor.Funcs{
				Update: func(_ context.Context, _ client.WithWatch, obj client.Object, _ ...client.UpdateOption) error {
					sent = append(sent, obj.(*v1.Secret).DeepCopy())
					return nil
				},
			}).Build()
			r := &Reconciler{Client: kube, recorder: record.NewFakeRecorder(1)}

			var seen int
			updated, err := r.updateSecret(t.Context(), logr.Discard(), existing, func(_ context.Context, secret *v1.Secret) error {
				seen = len(secret.ManagedFields)
				secret.Labels = map[string]string{"new": "label"}
				return nil
			}, &esv1.ExternalSecret{Name: "es", Namespace: "ns"}, "secret")
			require.NoError(t, err)
			assert.True(t, updated)
			assert.Equal(t, 1, seen, "the mutation must see the managedFields")
			require.Len(t, sent, 1)
			assert.Nil(t, sent[0].ManagedFields)
			assert.Equal(t, "label", sent[0].Labels["new"])
		})
	}
}

// builderIndexer registers field indexes on a fake client.
type builderIndexer struct{ *fakeclient.ClientBuilder }

func (b builderIndexer) IndexField(_ context.Context, obj client.Object, field string, extract client.IndexerFunc) error {
	b.WithIndex(obj, field, extract)
	return nil
}

// TestSwitchFromGeneratorFlagsOldStates replaces a generator by extract or find: the old states of the
// generator must still be flagged for garbage collection. The latest state is kept, as it always was.
func TestSwitchFromGeneratorFlagsOldStates(t *testing.T) {
	require.NoError(t, esv1.AddToScheme(scheme.Scheme))
	require.NoError(t, genv1alpha1.AddToScheme(scheme.Scheme))
	fakeProvider.Reset()
	t.Cleanup(fakeProvider.Reset)
	fakeProvider.WithGetSecretMap(map[string][]byte{"key": []byte("value")}, nil)
	fakeProvider.WithGetAllSecrets(map[string][]byte{"key": []byte("value")}, nil)

	for name, dataFrom := range map[string]esv1.ExternalSecretDataFromRemoteRef{
		"extract": {Extract: &esv1.ExternalSecretDataRemoteRef{Key: "remote"}},
		"find":    {Find: &esv1.ExternalSecretFind{}},
	} {
		for _, indexed := range []bool{true, false} {
			t.Run(name+map[bool]string{true: " with index", false: " without index"}[indexed], func(t *testing.T) {
				es := deletionES(esv1.DeletionPolicyRetain, nil)
				es.SetGroupVersionKind(esv1.SchemeGroupVersion.WithKind(esv1.ExtSecretKind))
				es.Spec.Data = nil
				es.Spec.DataFrom = []esv1.ExternalSecretDataFromRemoteRef{dataFrom}

				ownerKey := esutils.ObjectHash("ExternalSecret-" + es.Namespace + "-" + es.Name + "-0")
				state := func(name string, age time.Duration) *genv1alpha1.GeneratorState {
					return &genv1alpha1.GeneratorState{
						Name: name, Namespace: es.Namespace,
						CreationTimestamp: metav1.NewTime(time.Now().Add(-age)),
						Labels:            map[string]string{genv1alpha1.GeneratorStateLabelOwnerKey: ownerKey},
					}
				}
				builder := fakeclient.NewClientBuilder().WithScheme(scheme.Scheme).
					WithObjects(deletionStore(), state("old", time.Hour), state("latest", time.Minute))
				if indexed {
					require.NoError(t, statemanager.IndexOwnerKey(t.Context(), builderIndexer{builder}))
				}
				kube := builder.Build()
				r := &Reconciler{
					Client: kube, Scheme: scheme.Scheme, Log: logr.Discard(), recorder: record.NewFakeRecorder(10),
					EnableGeneratorState: true, generatorStateIndexEnabled: indexed,
				}

				data, err := r.GetProviderSecretData(t.Context(), es)
				require.NoError(t, err)
				require.Equal(t, map[string][]byte{"key": []byte("value")}, data)

				got := &genv1alpha1.GeneratorState{}
				require.NoError(t, kube.Get(t.Context(), client.ObjectKey{Namespace: es.Namespace, Name: "old"}, got))
				assert.NotNil(t, got.Spec.GarbageCollectionDeadline)
				require.NoError(t, kube.Get(t.Context(), client.ObjectKey{Namespace: es.Namespace, Name: "latest"}, got))
				assert.Nil(t, got.Spec.GarbageCollectionDeadline)
			})
		}
	}
}
