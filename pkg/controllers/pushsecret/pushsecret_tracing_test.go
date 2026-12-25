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
	"fmt"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"

	esapi "github.com/external-secrets/external-secrets/apis/externalsecrets/v1alpha1"
	"github.com/external-secrets/external-secrets/pkg/tracing"
)

func TestReconcileTracing(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	require.NoError(t, esapi.AddToScheme(scheme))

	ps := &esapi.PushSecret{
		Name: "acme-ps", Namespace: "acme-ns",
		Spec: esapi.PushSecretSpec{
			RefreshInterval: &metav1.Duration{Duration: time.Hour},
			Selector:        esapi.PushSecretSelector{Secret: &esapi.PushSecretSecret{Name: "acme-missing"}},
		},
	}

	for _, tt := range []struct {
		name, resource, wantOutcome string
		wantSpans                   []string
		wantErr                     bool
	}{
		{name: "not found", resource: "acme-gone", wantOutcome: tracing.OutcomeNotFound, wantSpans: []string{"pushsecret.reconcile"}},
		{
			name: "source secret missing", resource: ps.Name, wantOutcome: tracing.OutcomeError, wantErr: true,
			wantSpans: []string{"pushsecret.update_status", "pushsecret.reconcile"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			exporter := tracetest.NewInMemoryExporter()
			shutdown, err := tracing.InitWithExporter(tracing.Config{Enabled: true, SampleRatio: 1, Anonymize: true}, exporter)
			require.NoError(t, err)
			defer func() { require.NoError(t, shutdown(context.Background())) }()

			r := &Reconciler{
				Client: fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(ps.DeepCopy()).WithStatusSubresource(ps).Build(),
				Scheme: scheme, Log: logr.Discard(), recorder: record.NewFakeRecorder(10), ClusterSecretStoreEnabled: true,
			}
			_, err = r.Reconcile(context.Background(), ctrl.Request{Name: tt.resource, Namespace: ps.Namespace})
			assert.Equal(t, tt.wantErr, err != nil, "err: %v", err)

			require.NoError(t, otel.GetTracerProvider().(*sdktrace.TracerProvider).ForceFlush(context.Background()))
			spans := exporter.GetSpans()
			names := make([]string, 0, len(spans))
			for i := range spans {
				names = append(names, spans[i].Name)
			}
			require.Equal(t, tt.wantSpans, names)

			root := spans[len(spans)-1]
			assert.Contains(t, root.Attributes, tracing.AttrOutcome.String(tt.wantOutcome))
			assert.Contains(t, root.Attributes, tracing.AttrPushSecretName.String(tracing.Anon("ps", tt.resource)))
			if tt.wantErr {
				assert.Equal(t, "k8s_not_found", root.Status.Description)
				assert.Equal(t, root.SpanContext.SpanID(), spans[0].Parent.SpanID())
			}
			assert.NotContains(t, fmt.Sprintf("%+v", spans), "acme")
		})
	}
}
