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
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	esv1alpha1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1alpha1"
	genv1alpha1 "github.com/external-secrets/external-secrets/apis/generators/v1alpha1"
	"github.com/external-secrets/external-secrets/pkg/controllers/templating"
)

// DefaultCacheTransform drops metadata that no controller reads from objects before they are cached.
//
// Objects read from the cache are written back, so it only drops what a write cannot lose:
//   - managedFields: the API server keeps the live ones if an update has none.
//   - annotations of PartialObjectMetadata and Namespaces: these are only ever patched, never updated.
//
// Full Secrets and unstructured objects are left alone, because the ExternalSecret controller
// reads their managedFields. So is every type that is not listed here.
func DefaultCacheTransform(obj any) (any, error) {
	switch o := obj.(type) {
	case *metav1.PartialObjectMetadata:
		o.ManagedFields = nil
		o.Annotations = onlyDataHash(o.Annotations)
	case *corev1.Namespace:
		o.ManagedFields = nil
		delete(o.Annotations, corev1.LastAppliedConfigAnnotation)
	case *esv1.ExternalSecret,
		*esv1.SecretStore,
		*esv1.ClusterSecretStore,
		*esv1.ClusterExternalSecret,
		*esv1alpha1.PushSecret,
		*esv1alpha1.ClusterPushSecret,
		*genv1alpha1.GeneratorState:
		// the annotations of an ExternalSecret are part of its synced resource version, keep all of them.
		o.(metav1.Object).SetManagedFields(nil)
	}
	return obj, nil
}

// onlyDataHash returns the data hash annotation, if there is one. It returns a new map,
// so that the values of the other annotations can be freed.
func onlyDataHash(annotations map[string]string) map[string]string {
	hash, ok := annotations[esv1.AnnotationDataHash]
	if !ok {
		return nil
	}
	return map[string]string{esv1.AnnotationDataHash: hash}
}

// ManagedSecretCacheTransform drops the managedFields entries of a Secret that were not written by an
// ExternalSecret, before it is cached. The controller only looks for its own entries.
//
// A Secret from this cache must not be sent in an Update with its managedFields: the API server would
// replace the live ones with them. Annotations are kept because the controller does send them.
func ManagedSecretCacheTransform(obj any) (any, error) {
	secret, ok := obj.(*corev1.Secret)
	if !ok {
		return obj, nil
	}

	// this does not filter in place, so that the dropped entries can be freed.
	var owned []metav1.ManagedFieldsEntry
	for _, entry := range secret.ManagedFields {
		if strings.HasPrefix(entry.Manager, templating.FieldOwnerPrefix) {
			owned = append(owned, entry)
		}
	}
	secret.ManagedFields = owned
	return secret, nil
}
