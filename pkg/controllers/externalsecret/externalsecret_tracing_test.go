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
	"fmt"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/pkg/tracing"
)

func TestReconcileTracing(t *testing.T) {
	require.NoError(t, esv1.AddToScheme(scheme.Scheme))

	// every name contains "acme", so that a single check finds any of them in the traces.
	const (
		namespace   = "acme-ns"
		esName      = "acme-es"
		secretValue = "super-secret-password-123"
	)
	ref := esv1.ExternalSecretDataRemoteRef{Key: "acme/shared-key"}

	for _, tt := range []struct {
		name        string
		manifest    *esv1.ManifestReference
		template    *esv1.ExternalSecretTemplate
		providerErr error
		wantErr     bool
		wantOutcome string
		// wantTree maps a span to its parent.
		wantTree map[string]string
	}{
		{
			name:        "synced",
			template:    &esv1.ExternalSecretTemplate{Data: map[string]string{"out": "rendered {{ .a }}"}},
			wantOutcome: tracing.OutcomeSynced,
			wantTree: map[string]string{
				spanReconcile:         "",
				spanGetTargetSecret:   spanReconcile,
				spanGetProviderData:   spanReconcile,
				"provider.get_secret": spanGetProviderData,
				spanDeleteOrphans:     spanReconcile,
				spanWriteSecret:       spanReconcile,
				spanApplyTemplate:     spanWriteSecret,
				spanUpdateStatus:      spanReconcile,
			},
		},
		{
			name:        "generic target synced",
			manifest:    &esv1.ManifestReference{APIVersion: "v1", Kind: "ConfigMap"},
			wantOutcome: tracing.OutcomeSynced,
			wantTree: map[string]string{
				spanReconcile:         "",
				spanGetTargetSecret:   spanReconcile,
				spanGetProviderData:   spanReconcile,
				"provider.get_secret": spanGetProviderData,
				spanApplyTemplate:     spanReconcile,
				spanWriteSecret:       spanReconcile,
				spanUpdateStatus:      spanReconcile,
			},
		},
		{
			name:        "provider error",
			providerErr: errors.New("acme rejected " + secretValue),
			wantErr:     true,
			wantOutcome: tracing.OutcomeError,
			wantTree: map[string]string{
				spanReconcile:         "",
				spanGetTargetSecret:   spanReconcile,
				spanGetProviderData:   spanReconcile,
				"provider.get_secret": spanGetProviderData,
				spanUpdateStatus:      spanReconcile,
			},
		},
		{
			// rendering errors can echo the values passed to the template.
			name:        "template error",
			template:    &esv1.ExternalSecretTemplate{Data: map[string]string{"out": "{{ .a | fail }}"}},
			wantErr:     true,
			wantOutcome: tracing.OutcomeError,
			wantTree: map[string]string{
				spanReconcile:         "",
				spanGetTargetSecret:   spanReconcile,
				spanGetProviderData:   spanReconcile,
				"provider.get_secret": spanGetProviderData,
				spanDeleteOrphans:     spanReconcile,
				spanWriteSecret:       spanReconcile,
				spanApplyTemplate:     spanWriteSecret,
				spanUpdateStatus:      spanReconcile,
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.template != nil {
				tt.template.EngineVersion = esv1.TemplateEngineV2
			}
			es := &esv1.ExternalSecret{
				Name: esName, Namespace: namespace, UID: "es-uid",
				Spec: esv1.ExternalSecretSpec{
					RefreshInterval: &metav1.Duration{Duration: time.Hour},
					RefreshPolicy:   esv1.RefreshPolicyPeriodic,
					SecretStoreRef:  esv1.SecretStoreRef{Name: "acme-store"},
					Data:            []esv1.ExternalSecretData{{SecretKey: "a", RemoteRef: ref}, {SecretKey: "b", RemoteRef: ref}},
					Target: esv1.ExternalSecretTarget{
						Name: "acme-target", CreationPolicy: esv1.CreatePolicyOwner, Manifest: tt.manifest, Template: tt.template,
					},
				},
			}
			store := &esv1.SecretStore{
				Name: "acme-store", Namespace: namespace,
				Spec: esv1.SecretStoreSpec{Provider: &esv1.SecretStoreProvider{
					AWS: &esv1.AWSProvider{Service: esv1.AWSServiceSecretsManager},
				}},
			}
			fakeProvider.Reset()
			defer fakeProvider.Reset()
			fakeProvider.WithGetSecret([]byte(secretValue), tt.providerErr)

			exporter := tracetest.NewInMemoryExporter()
			shutdown, err := tracing.InitWithExporter(tracing.Config{Enabled: true, SampleRatio: 1, Anonymize: true}, exporter)
			require.NoError(t, err)
			defer func() { require.NoError(t, shutdown(context.Background())) }()

			kube := fakeclient.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(es, store).
				WithStatusSubresource(&esv1.ExternalSecret{}).Build()
			r := &Reconciler{
				Client: kube, SecretClient: kube, Scheme: scheme.Scheme,
				Log: logr.Discard(), recorder: record.NewFakeRecorder(100),
				ControllerClass: "acme-class", AllowGenericTargets: true,
				informerManager: noopInformerManager{}, RequeueInterval: time.Hour,
			}
			_, err = r.Reconcile(context.Background(), ctrl.Request{Name: esName, Namespace: namespace})
			assert.Equal(t, tt.wantErr, err != nil, "err: %v", err)

			require.NoError(t, otel.GetTracerProvider().(*sdktrace.TracerProvider).ForceFlush(context.Background()))
			spans := exporter.GetSpans()

			names := map[string]string{}
			for i := range spans {
				names[spans[i].SpanContext.SpanID().String()] = spans[i].Name
			}
			tree := map[string]string{}
			remoteKeys := map[string]int{}
			var root map[attribute.Key]attribute.Value
			for i := range spans {
				tree[spans[i].Name] = names[spans[i].Parent.SpanID().String()]
				attrs := map[attribute.Key]attribute.Value{}
				for _, kv := range spans[i].Attributes {
					attrs[kv.Key] = kv.Value
				}
				switch spans[i].Name {
				case spanReconcile:
					root = attrs
					assert.Equal(t, tt.wantErr, spans[i].Status.Code == codes.Error)
				case spanWriteSecret:
					assert.Equal(t, writeOpCreate, attrs[tracing.AttrWriteOp].AsString())
				case "provider.get_secret":
					remoteKeys[attrs[tracing.AttrRemoteKey].AsString()]++
					assert.Equal(t, esv1.SecretStoreKind, attrs[tracing.AttrStoreKind].AsString())
					assert.Equal(t, tracing.Anon("store", "acme-store"), attrs[tracing.AttrStoreName].AsString())
				}
			}
			assert.Equal(t, tt.wantTree, tree)
			assert.Equal(t, tt.wantOutcome, root[tracing.AttrOutcome].AsString())
			assert.Equal(t, int64(2), root[tracing.AttrDataCount].AsInt64())
			assert.Equal(t, string(esv1.CreatePolicyOwner), root[tracing.AttrCreationPolicy].AsString())
			assert.Equal(t, tt.template != nil, root[tracing.AttrHasTemplate].AsBool())
			assert.Len(t, remoteKeys, 1, "both entries read the same remote key")
			if tt.providerErr == nil {
				assert.Equal(t, 2, remoteKeys[tracing.Anon("key", ref.Key)])
			}

			dump := fmt.Sprintf("%+v", spans)
			assert.NotContains(t, dump, secretValue)
			assert.NotContains(t, dump, "acme")
		})
	}
}
