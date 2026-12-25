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

package clusterexternalsecret

import (
	"context"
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
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
)

func TestClusterExternalSecretPredicate(t *testing.T) {
	now := metav1.NewTime(time.Now())
	base := func() *esv1.ClusterExternalSecret {
		return &esv1.ClusterExternalSecret{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "ces",
				Generation:      1,
				ResourceVersion: "10",
				Labels:          map[string]string{"team": "core"},
				Annotations:     map[string]string{"note": "v1"},
			},
		}
	}

	pred := clusterExternalSecretPredicate()
	assert.True(t, pred.Create(event.CreateEvent{Object: base()}))
	assert.True(t, pred.Delete(event.DeleteEvent{Object: base()}))

	tests := []struct {
		name   string
		mutate func(*esv1.ClusterExternalSecret)
		want   bool
	}{
		{
			name: "status and rv only change is dropped",
			mutate: func(obj *esv1.ClusterExternalSecret) {
				obj.ResourceVersion = "11"
				obj.Status.ProvisionedNamespaces = []string{"ns-a"}
			},
			want: false,
		},
		{
			name: "generation change passes",
			mutate: func(obj *esv1.ClusterExternalSecret) {
				obj.Generation = 2
			},
			want: true,
		},
		{
			name: "label change passes",
			mutate: func(obj *esv1.ClusterExternalSecret) {
				obj.Labels["team"] = "platform"
			},
			want: true,
		},
		{
			name: "force-sync annotation change passes",
			mutate: func(obj *esv1.ClusterExternalSecret) {
				obj.Annotations[esv1.AnnotationForceSync] = "12345"
			},
			want: true,
		},
		{
			name: "deletion timestamp transition passes",
			mutate: func(obj *esv1.ClusterExternalSecret) {
				obj.DeletionTimestamp = &now
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oldObj := base()
			newObj := base()
			tt.mutate(newObj)
			got := pred.Update(event.UpdateEvent{ObjectOld: oldObj, ObjectNew: newObj})
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestOwnedExternalSecretPredicate(t *testing.T) {
	now := metav1.NewTime(time.Now())
	base := func() *esv1.ExternalSecret {
		return &esv1.ExternalSecret{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "child-es",
				Namespace:       "ns-a",
				Generation:      1,
				ResourceVersion: "100",
				Labels:          map[string]string{"app": "demo"},
				Annotations:     map[string]string{"note": "v1"},
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: esv1.SchemeGroupVersion.String(),
					Kind:       esv1.ClusterExtSecretKind,
					Name:       "ces",
					UID:        "ces-uid",
					Controller: new(true),
				}},
			},
		}
	}

	pred := ownedExternalSecretPredicate()
	assert.False(t, pred.Create(event.CreateEvent{Object: base(), IsInInitialList: true}))
	assert.True(t, pred.Create(event.CreateEvent{Object: base(), IsInInitialList: false}))
	assert.True(t, pred.Delete(event.DeleteEvent{Object: base()}))

	tests := []struct {
		name   string
		mutate func(*esv1.ExternalSecret)
		want   bool
	}{
		{
			name: "status and rv only change is dropped",
			mutate: func(obj *esv1.ExternalSecret) {
				obj.ResourceVersion = "101"
				obj.Status.RefreshTime = now
				obj.Status.SyncedResourceVersion = "1-abc"
			},
			want: false,
		},
		{
			name: "generation change passes",
			mutate: func(obj *esv1.ExternalSecret) {
				obj.Generation = 2
			},
			want: true,
		},
		{
			name: "label change passes",
			mutate: func(obj *esv1.ExternalSecret) {
				obj.Labels["app"] = "changed"
			},
			want: true,
		},
		{
			name: "annotation change passes",
			mutate: func(obj *esv1.ExternalSecret) {
				obj.Annotations["note"] = "v2"
			},
			want: true,
		},
		{
			name: "owner reference removal passes",
			mutate: func(obj *esv1.ExternalSecret) {
				obj.OwnerReferences = nil
			},
			want: true,
		},
		{
			name: "deletion timestamp transition passes",
			mutate: func(obj *esv1.ExternalSecret) {
				obj.DeletionTimestamp = &now
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oldObj := base()
			newObj := base()
			tt.mutate(newObj)
			got := pred.Update(event.UpdateEvent{ObjectOld: oldObj, ObjectNew: newObj})
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCESReconcileSkipsNoOpStatusPatch(t *testing.T) {
	s := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(s))
	require.NoError(t, esv1.AddToScheme(s))

	ns := &v1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "ns-target",
			Labels: map[string]string{"env": "prod"},
		},
	}
	ces := &esv1.ClusterExternalSecret{
		ObjectMeta: metav1.ObjectMeta{
			Name: "ces-noop",
			UID:  "ces-uid-1",
		},
		Spec: esv1.ClusterExternalSecretSpec{
			NamespaceSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"env": "prod"},
			},
			ExternalSecretName: "target-es",
		},
	}

	var statusPatches atomic.Int32
	kube := fakeclient.NewClientBuilder().
		WithScheme(s).
		WithObjects(ns, ces).
		WithStatusSubresource(&esv1.ClusterExternalSecret{}).
		WithIndex(&esv1.ExternalSecret{}, indexESOwnerField, func(obj client.Object) []string {
			if owner := ownerClusterExternalSecret(obj); owner != "" {
				return []string{owner}
			}
			return nil
		}).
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
		RequeueInterval: time.Hour,
	}

	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: ces.Name}}
	_, err := r.Reconcile(t.Context(), req)
	require.NoError(t, err)
	assert.Equal(t, int32(1), statusPatches.Load(), "first reconcile should patch initial status")

	_, err = r.Reconcile(t.Context(), req)
	require.NoError(t, err)
	assert.Equal(t, int32(1), statusPatches.Load(), "unchanged second reconcile must skip Status().Patch")
}
