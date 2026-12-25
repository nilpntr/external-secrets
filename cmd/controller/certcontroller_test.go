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

package controller

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admissionregistration "k8s.io/api/admissionregistration/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apiextensions "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

func TestBuildCertControllerCacheByObjectEndpointSliceScoping(t *testing.T) {
	t.Run("scopes EndpointSlice to serviceNamespace and serviceName", func(t *testing.T) {
		byObj := buildCertControllerCacheByObject(false, "eso-ns", "eso-webhook")
		require.Len(t, byObj, 1)

		var epsCfg *cache.ByObject
		for obj, cfg := range byObj {
			if _, ok := obj.(*discoveryv1.EndpointSlice); ok {
				c := cfg
				epsCfg = &c
			}
		}
		require.NotNil(t, epsCfg)
		assert.Contains(t, epsCfg.Namespaces, "eso-ns")
		assert.Len(t, epsCfg.Namespaces, 1)
		require.NotNil(t, epsCfg.Label)
		assert.True(t, epsCfg.Label.Matches(labels.Set{discoveryv1.LabelServiceName: "eso-webhook"}))
		assert.False(t, epsCfg.Label.Matches(labels.Set{discoveryv1.LabelServiceName: "other-svc"}))
	})

	t.Run("omits EndpointSlice scope when namespace or service name is empty", func(t *testing.T) {
		assert.Empty(t, buildCertControllerCacheByObject(false, "", "eso-webhook"))
		assert.Empty(t, buildCertControllerCacheByObject(false, "eso-ns", ""))
		assert.Empty(t, buildCertControllerCacheByObject(false, "", ""))
	})

	t.Run("combines partial cache with EndpointSlice scoping", func(t *testing.T) {
		byObj := buildCertControllerCacheByObject(true, "eso-ns", "eso-webhook")
		require.Len(t, byObj, 3)

		var hasVWC, hasCRD, hasEPS bool
		for obj := range byObj {
			switch obj.(type) {
			case *admissionregistration.ValidatingWebhookConfiguration:
				hasVWC = true
			case *apiextensions.CustomResourceDefinition:
				hasCRD = true
			case *discoveryv1.EndpointSlice:
				hasEPS = true
			}
		}
		assert.True(t, hasVWC)
		assert.True(t, hasCRD)
		assert.True(t, hasEPS)
	})
}

func TestBuildCertControllerManagerOptionsLeaderElectionReleaseOnCancel(t *testing.T) {
	opts := buildCertControllerManagerOptions(server.Options{}, ":8081", true, true, "eso-ns", "eso-webhook")
	assert.True(t, opts.LeaderElection)
	assert.Equal(t, "crd-certs-controller", opts.LeaderElectionID)
	assert.True(t, opts.LeaderElectionReleaseOnCancel)
	assert.Len(t, opts.Cache.ByObject, 3)
}
