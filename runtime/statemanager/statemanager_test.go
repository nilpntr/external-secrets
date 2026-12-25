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

package statemanager

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	genapi "github.com/external-secrets/external-secrets/apis/generators/v1alpha1"
)

// builderIndexer registers field indexes on a fake client.
type builderIndexer struct{ *fake.ClientBuilder }

func (b builderIndexer) IndexField(_ context.Context, obj client.Object, field string, extract client.IndexerFunc) error {
	b.WithIndex(obj, field, extract)
	return nil
}

func TestStateLookup(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, genapi.AddToScheme(scheme))
	require.NoError(t, esv1.AddToScheme(scheme))

	owner := &esv1.ExternalSecret{Name: "es", Namespace: "ns"}
	owner.SetGroupVersionKind(esv1.SchemeGroupVersion.WithKind(esv1.ExtSecretKind))
	created := time.Now().Add(-time.Hour).Truncate(time.Second)
	state := func(name, namespace, key string, age time.Duration) *genapi.GeneratorState {
		return &genapi.GeneratorState{
			Name: name, Namespace: namespace,
			CreationTimestamp: metav1.NewTime(created.Add(-age)),
			Labels:            map[string]string{genapi.GeneratorStateLabelOwnerKey: key},
		}
	}
	key := ownerKey(owner, "0")

	for name, indexed := range map[string]bool{"index": true, "labels": false} {
		t.Run(name, func(t *testing.T) {
			var fieldLists, labelLists int
			unlabeled := state("unlabeled", "ns", "", 0)
			unlabeled.Labels = nil
			builder := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
				state("older", "ns", key, 2*time.Minute),
				state("old", "ns", key, time.Minute),
				state("latest", "ns", key, 0),
				state("other-key", "ns", ownerKey(owner, "1"), time.Minute),
				state("other-namespace", "other", key, time.Minute),
				unlabeled,
			).WithInterceptorFuncs(interceptor.Funcs{
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					o := (&client.ListOptions{}).ApplyOptions(opts)
					if o.FieldSelector != nil {
						fieldLists++
					}
					if o.LabelSelector != nil {
						labelLists++
					}
					return c.List(ctx, list, opts...)
				},
			})
			if indexed {
				require.NoError(t, IndexOwnerKey(t.Context(), builderIndexer{builder}))
			}
			kube := builder.Build()
			m := New(t.Context(), kube, scheme, "ns", owner, WithOwnerKeyIndex(indexed))

			latest, err := m.GetLatestState("0")
			require.NoError(t, err)
			require.NotNil(t, latest)
			assert.Equal(t, "latest", latest.Name)

			missing, err := m.GetLatestState("2")
			require.NoError(t, err)
			assert.Nil(t, missing)

			// this is what an ExternalSecret without a generator does on each refresh
			m.EnqueueFlagLatestStateForGC("0")
			m.EnqueueFlagLatestStateForGC("2")
			require.NoError(t, m.Commit())

			var states genapi.GeneratorStateList
			require.NoError(t, kube.List(t.Context(), &states))
			var flagged []string
			for _, s := range states.Items {
				if s.Spec.GarbageCollectionDeadline != nil {
					flagged = append(flagged, s.Name)
				}
			}
			assert.ElementsMatch(t, []string{"older", "old"}, flagged)

			if indexed {
				assert.Equal(t, 4, fieldLists)
				assert.Zero(t, labelLists)
			} else {
				assert.Equal(t, 4, labelLists)
				assert.Zero(t, fieldLists)
			}
		})
	}
}
