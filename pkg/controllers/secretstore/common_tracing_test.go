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

package secretstore

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/pkg/tracing"
)

type validateClient struct {
	MockFakeClient
	err error
}

func (c *validateClient) Validate() (esv1.ValidationResult, error) {
	if c.err != nil {
		return esv1.ValidationResultError, c.err
	}
	return esv1.ValidationResultReady, nil
}

func TestReconcileTracing(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, esv1.AddToScheme(scheme))

	for name, validateErr := range map[string]error{"valid": nil, "invalid": errors.New(providerLeak)} {
		t.Run(name, func(t *testing.T) {
			esv1.ForceRegister(&WrapProvider{
				newClientFunc: func(context.Context, esv1.GenericStore, client.Client, string) (esv1.SecretsClient, error) {
					return &validateClient{err: validateErr}, nil
				},
			}, &esv1.SecretStoreProvider{AWS: &esv1.AWSProvider{}}, esv1.MaintenanceStatusMaintained)

			exporter := tracetest.NewInMemoryExporter()
			shutdown, err := tracing.InitWithExporter(tracing.Config{Enabled: true, SampleRatio: 1, Anonymize: true}, exporter)
			require.NoError(t, err)
			defer func() { require.NoError(t, shutdown(context.Background())) }()

			store := &esv1.SecretStore{
				Name: "acme-store", Namespace: "acme-ns",
				Spec: esv1.SecretStoreSpec{Provider: &esv1.SecretStoreProvider{AWS: &esv1.AWSProvider{}}},
			}
			r := &StoreReconciler{
				Client: fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(store).WithStatusSubresource(store).Build(),
				Log:    logr.Discard(), recorder: record.NewFakeRecorder(10),
			}
			_, err = r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(store)})
			assert.Equal(t, validateErr != nil, err != nil)

			require.NoError(t, otel.GetTracerProvider().(*sdktrace.TracerProvider).ForceFlush(context.Background()))
			spans := exporter.GetSpans()
			require.Len(t, spans, 2)
			validate, root := spans[0], spans[1]
			assert.Equal(t, "secretstore.validate", validate.Name)
			assert.Equal(t, "secretstore.reconcile", root.Name)
			assert.Equal(t, root.SpanContext.SpanID(), validate.Parent.SpanID())
			assert.Equal(t, validateErr != nil, validate.Status.Code == codes.Error)
			assert.Contains(t, root.Attributes, tracing.AttrStoreValid.Bool(validateErr == nil))
			assert.Contains(t, root.Attributes, tracing.AttrStoreName.String(tracing.Anon("store", "acme-store")))
			assert.Contains(t, root.Attributes, tracing.AttrStoreKind.String(esv1.SecretStoreKind))

			dump := fmt.Sprintf("%+v", spans)
			assert.NotContains(t, dump, providerLeak)
			assert.NotContains(t, dump, "acme")
		})
	}
}
