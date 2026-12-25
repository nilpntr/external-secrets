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

package pushsecret

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"

	esapi "github.com/external-secrets/external-secrets/apis/externalsecrets/v1alpha1"
	ctrlutil "github.com/external-secrets/external-secrets/pkg/controllers/util"
)

func TestPushSecretWatchPredicate_Update(t *testing.T) {
	now := metav1.NewTime(time.Now())

	base := func() *esapi.PushSecret {
		return &esapi.PushSecret{
			Name:        "ps",
			Namespace:   "ns",
			Generation:  1,
			Labels:      map[string]string{"app": "demo"},
			Annotations: map[string]string{"owner": "guppi"},
		}
	}

	tests := []struct {
		name   string
		mutate func(newObj *esapi.PushSecret)
		want   bool
	}{
		{
			name: "status-only change is filtered out",
			mutate: func(newObj *esapi.PushSecret) {
				newObj.Status.SyncedResourceVersion = "rv-2"
				newObj.Status.RefreshTime = now
			},
			want: false,
		},
		{
			name: "generation bump triggers reconcile",
			mutate: func(newObj *esapi.PushSecret) {
				newObj.Generation = 2
			},
			want: true,
		},
		{
			name: "label change triggers reconcile",
			mutate: func(newObj *esapi.PushSecret) {
				newObj.Labels["app"] = "demo2"
			},
			want: true,
		},
		{
			name: "annotation change triggers reconcile",
			mutate: func(newObj *esapi.PushSecret) {
				newObj.Annotations["owner"] = "captain"
			},
			want: true,
		},
		{
			name: "deletion timestamp appearance triggers reconcile",
			mutate: func(newObj *esapi.PushSecret) {
				newObj.DeletionTimestamp = &now
			},
			want: true,
		},
	}

	pred := pushSecretWatchPredicate()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oldObj := base()
			newObj := base()
			tt.mutate(newObj)

			got := pred.Update(event.UpdateEvent{
				ObjectOld: oldObj,
				ObjectNew: newObj,
			})
			if got != tt.want {
				t.Errorf("predicate.Update = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPushSecretReconcileSkipsNoOpStatusPatch(t *testing.T) {
	s := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(s))
	require.NoError(t, esapi.AddToScheme(s))

	ps := &esapi.PushSecret{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "ps-noop",
			Namespace:  "default",
			Generation: 1,
		},
		Spec: esapi.PushSecretSpec{
			RefreshInterval: &metav1.Duration{Duration: time.Hour},
			DeletionPolicy:  esapi.PushSecretDeletionPolicyNone,
		},
	}
	ps.Status.SyncedResourceVersion = ctrlutil.GetResourceVersion(ps.ObjectMeta)
	ps.Status.RefreshTime = metav1.NewTime(time.Now())

	var statusPatches atomic.Int32
	kube := fakeclient.NewClientBuilder().
		WithScheme(s).
		WithObjects(ps).
		WithStatusSubresource(&esapi.PushSecret{}).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourcePatch: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
				if subResourceName == "status" {
					statusPatches.Add(1)
				}
				return c.SubResource(subResourceName).Patch(ctx, obj, patch, opts...)
			},
		}).
		Build()

	r := &Reconciler{
		Client:          kube,
		Log:             logr.Discard(),
		Scheme:          s,
		recorder:        record.NewFakeRecorder(10),
		RequeueInterval: time.Hour,
	}

	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: ps.Name, Namespace: ps.Namespace}}
	res, err := r.Reconcile(t.Context(), req)
	require.NoError(t, err)
	assert.Positive(t, res.RequeueAfter)
	assert.Equal(t, int32(0), statusPatches.Load(), "reconcile returning early on !shouldRefresh must skip Status().Patch")

	// Force a failure (missing selector) to verify status patch DOES run when status changes,
	// and skips on a subsequent identical failure.
	var cur esapi.PushSecret
	require.NoError(t, kube.Get(t.Context(), req.NamespacedName, &cur))
	cur.Generation = 2
	require.NoError(t, kube.Update(t.Context(), &cur))

	_, err = r.Reconcile(t.Context(), req)
	require.Error(t, err)
	assert.Equal(t, int32(1), statusPatches.Load(), "status change must patch status")

	_, err = r.Reconcile(t.Context(), req)
	require.Error(t, err)
	assert.Equal(t, int32(1), statusPatches.Load(), "identical repeated failure must skip no-op Status().Patch")
}
