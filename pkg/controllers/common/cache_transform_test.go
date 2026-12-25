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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	esv1alpha1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1alpha1"
	genv1alpha1 "github.com/external-secrets/external-secrets/apis/generators/v1alpha1"
	"github.com/external-secrets/external-secrets/pkg/controllers/templating"
)

func transformTestMeta() metav1.ObjectMeta {
	now := metav1.Now()
	return metav1.ObjectMeta{
		Name: "name", Namespace: "ns", UID: "uid", ResourceVersion: "7", Generation: 3,
		Labels: map[string]string{
			esv1.LabelManaged:        esv1.LabelManagedValue,
			esv1.LabelOwner:          "owner-hash",
			labelExternalSecretsType: "webhook",
			"tenant.example/team":    "payments",
			"helm.sh/chart":          "my-app-1.0.0",
		},
		OwnerReferences:   []metav1.OwnerReference{{Kind: "ExternalSecret", Name: "es"}},
		DeletionTimestamp: &now,
		Finalizers:        []string{"finalizer"},
		Annotations: map[string]string{
			esv1.AnnotationDataHash:            "hash",
			esv1.AnnotationForceSync:           "1",
			corev1.LastAppliedConfigAnnotation: "{}",
		},
		ManagedFields: []metav1.ManagedFieldsEntry{
			{Manager: "kubectl"},
			{Manager: templating.FieldOwner("es")},
		},
	}
}

func TestDefaultCacheTransform(t *testing.T) {
	unchanged := func(*metav1.ObjectMeta) {}
	noManagedFields := func(m *metav1.ObjectMeta) { m.ManagedFields = nil }

	tests := map[string]struct {
		obj  func(metav1.ObjectMeta) client.Object
		want func(*metav1.ObjectMeta)
	}{
		"PartialObjectMetadata": {
			obj: func(m metav1.ObjectMeta) client.Object { return &metav1.PartialObjectMetadata{ObjectMeta: m} },
			want: func(m *metav1.ObjectMeta) {
				m.ManagedFields = nil
				m.Annotations = map[string]string{esv1.AnnotationDataHash: "hash"}
				m.Labels = map[string]string{
					esv1.LabelManaged:        esv1.LabelManagedValue,
					esv1.LabelOwner:          "owner-hash",
					labelExternalSecretsType: "webhook",
				}
			},
		},
		"Namespace": {
			obj: func(m metav1.ObjectMeta) client.Object { return &corev1.Namespace{ObjectMeta: m} },
			want: func(m *metav1.ObjectMeta) {
				m.ManagedFields = nil
				delete(m.Annotations, corev1.LastAppliedConfigAnnotation)
			},
		},
		"Secret":                {func(m metav1.ObjectMeta) client.Object { return &corev1.Secret{ObjectMeta: m} }, unchanged},
		"ConfigMap":             {func(m metav1.ObjectMeta) client.Object { return &corev1.ConfigMap{ObjectMeta: m} }, unchanged},
		"ExternalSecret":        {func(m metav1.ObjectMeta) client.Object { return &esv1.ExternalSecret{ObjectMeta: m} }, noManagedFields},
		"SecretStore":           {func(m metav1.ObjectMeta) client.Object { return &esv1.SecretStore{ObjectMeta: m} }, noManagedFields},
		"ClusterSecretStore":    {func(m metav1.ObjectMeta) client.Object { return &esv1.ClusterSecretStore{ObjectMeta: m} }, noManagedFields},
		"ClusterExternalSecret": {func(m metav1.ObjectMeta) client.Object { return &esv1.ClusterExternalSecret{ObjectMeta: m} }, noManagedFields},
		"PushSecret":            {func(m metav1.ObjectMeta) client.Object { return &esv1alpha1.PushSecret{ObjectMeta: m} }, noManagedFields},
		"ClusterPushSecret":     {func(m metav1.ObjectMeta) client.Object { return &esv1alpha1.ClusterPushSecret{ObjectMeta: m} }, noManagedFields},
		"GeneratorState":        {func(m metav1.ObjectMeta) client.Object { return &genv1alpha1.GeneratorState{ObjectMeta: m} }, noManagedFields},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			meta := transformTestMeta()
			wantMeta := *meta.DeepCopy()
			tt.want(&wantMeta)
			obj := tt.obj(meta)

			// the informer may transform an object more than once
			for range 2 {
				got, err := DefaultCacheTransform(obj)
				require.NoError(t, err)
				assert.Equal(t, tt.obj(wantMeta), got)
			}
		})
	}
}

func TestDefaultCacheTransformWithoutMetadata(t *testing.T) {
	for _, obj := range []any{&metav1.PartialObjectMetadata{}, &corev1.Namespace{}, &esv1.ExternalSecret{}} {
		_, err := DefaultCacheTransform(obj)
		require.NoError(t, err)
	}
}

func TestDefaultCacheTransformDropsUnrelatedPartialLabels(t *testing.T) {
	origLabels := map[string]string{
		"app.kubernetes.io/name":     "unrelated-app",
		"app.kubernetes.io/instance": "prod",
		"tenant.example/cost-center": "cc-42",
	}
	meta := &metav1.PartialObjectMetadata{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "unrelated-secret",
			Namespace: "tenant-a",
			Labels:    origLabels,
		},
	}

	got, err := DefaultCacheTransform(meta)
	require.NoError(t, err)
	assert.Nil(t, got.(*metav1.PartialObjectMetadata).Labels, "unrelated labels should be dropped to nil")
	assert.Len(t, origLabels, 3, "original map must not be mutated in place")

	// When a known label is present, only known labels are copied into a fresh map.
	origManaged := map[string]string{
		esv1.LabelManaged:     esv1.LabelManagedValue,
		"tenant.example/team": "platform",
	}
	managed := &metav1.PartialObjectMetadata{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "managed-secret",
			Namespace: "tenant-a",
			Labels:    origManaged,
		},
	}
	got, err = DefaultCacheTransform(managed)
	require.NoError(t, err)
	gotLabels := got.(*metav1.PartialObjectMetadata).Labels
	assert.Equal(t, map[string]string{esv1.LabelManaged: esv1.LabelManagedValue}, gotLabels)
	assert.Len(t, origManaged, 2, "must allocate a fresh map so the oversized backing table can be freed")
}

func TestCacheTransformsLeaveOthersAlone(t *testing.T) {
	target := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "ConfigMap"}}
	target.SetManagedFields(transformTestMeta().ManagedFields)
	target.SetAnnotations(transformTestMeta().Annotations)

	for name, transform := range map[string]toolscache.TransformFunc{
		"default": DefaultCacheTransform, "managed secrets": ManagedSecretCacheTransform,
	} {
		t.Run(name, func(t *testing.T) {
			want := target.DeepCopy()
			got, err := transform(target)
			require.NoError(t, err)
			assert.Equal(t, want, got)

			tombstone := toolscache.DeletedFinalStateUnknown{Key: "ns/name"}
			got, err = transform(tombstone)
			require.NoError(t, err)
			assert.Equal(t, tombstone, got)
		})
	}
}

func TestManagedSecretCacheTransform(t *testing.T) {
	longName := "an-external-secret-with-a-name-so-long-that-its-field-owner-is-hashed"
	owned := []metav1.ManagedFieldsEntry{
		{Manager: templating.FieldOwner("es"), FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:data":{"f:a":{}}}`)}},
		{Manager: templating.FieldOwner(longName), Operation: metav1.ManagedFieldsOperationUpdate},
	}
	secret := &corev1.Secret{ObjectMeta: transformTestMeta(), Data: map[string][]byte{"a": []byte("b")}}
	secret.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "kubectl"}, owned[0], {Manager: "external-secrets"}, owned[1]}
	want := secret.DeepCopy()
	want.ManagedFields = owned

	for range 2 {
		got, err := ManagedSecretCacheTransform(secret)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}

	// an empty slice, unlike nil, asks the API server to reset the field.
	secret.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "kubectl"}}
	_, err := ManagedSecretCacheTransform(secret)
	require.NoError(t, err)
	assert.Nil(t, secret.ManagedFields)
}
