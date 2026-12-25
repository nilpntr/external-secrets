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

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	ctrl "sigs.k8s.io/controller-runtime"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/pkg/tracing"
)

const (
	spanReconcile       = "externalsecret.reconcile"
	spanGetTargetSecret = "externalsecret.get_target_secret"
	spanGetProviderData = "externalsecret.get_provider_data"
	spanDeleteOrphans   = "externalsecret.delete_orphans"
	spanApplyTemplate   = "externalsecret.apply_template"
	spanWriteSecret     = "externalsecret.write_secret"
	spanUpdateStatus    = "externalsecret.update_status"

	writeOpCreate = "create"
	writeOpUpdate = "update"
	writeOpNoop   = "noop"

	providerOpGetSecret     = "get_secret"
	providerOpGetSecretMap  = "get_secret_map"
	providerOpGetAllSecrets = "get_all_secrets"
	providerOpGenerate      = "generate"
)

func (r *Reconciler) startReconcileSpan(ctx context.Context, req ctrl.Request) (context.Context, trace.Span) {
	return tracing.Start(ctx, spanReconcile,
		tracing.AttrNamespace.String(tracing.Anon("ns", req.Namespace)),
		tracing.AttrExternalSecretName.String(tracing.Anon("es", req.Name)),
		tracing.AttrControllerClass.String(tracing.Anon("class", r.ControllerClass)),
	)
}

func setExternalSecretAttributes(span trace.Span, es *esv1.ExternalSecret) {
	if !span.IsRecording() {
		return
	}
	span.SetAttributes(
		tracing.AttrRefreshPolicy.String(string(es.Spec.RefreshPolicy)),
		tracing.AttrCreationPolicy.String(string(es.Spec.Target.CreationPolicy)),
		tracing.AttrDataCount.Int(len(es.Spec.Data)),
		tracing.AttrDataFromCount.Int(len(es.Spec.DataFrom)),
		tracing.AttrHasTemplate.Bool(es.Spec.Target.Template != nil),
	)
}

func startWriteSpan(ctx context.Context, op string) (context.Context, trace.Span) {
	return tracing.Start(ctx, spanWriteSecret, tracing.AttrWriteOp.String(op))
}

// startProviderSpan starts the span of a provider call. remoteKey is empty for calls that do not read a single key.
func startProviderSpan(ctx context.Context, op string, storeRef esv1.SecretStoreRef, sourceRef *esv1.StoreGeneratorSourceRef, remoteKey string) (context.Context, trace.Span) {
	if !tracing.Enabled() {
		return tracing.Start(ctx, "")
	}
	// same precedence as secretstore.Manager.Get.
	if sourceRef != nil && sourceRef.SecretStoreRef != nil {
		storeRef = *sourceRef.SecretStoreRef
	}
	kind := storeRef.Kind
	if kind == "" {
		kind = esv1.SecretStoreKind
	}
	attrs := []attribute.KeyValue{
		tracing.AttrProviderOp.String(op),
		tracing.AttrStoreKind.String(kind),
		tracing.AttrStoreName.String(tracing.Anon("store", storeRef.Name)),
	}
	if remoteKey != "" {
		attrs = append(attrs, tracing.AttrRemoteKey.String(tracing.Anon("key", remoteKey)))
	}
	return tracing.Start(ctx, "provider."+op, attrs...)
}

func startGeneratorSpan(ctx context.Context, ref *esv1.GeneratorRef) (context.Context, trace.Span) {
	return tracing.Start(ctx, "generator.generate",
		tracing.AttrProviderOp.String(providerOpGenerate),
		tracing.AttrGeneratorKind.String(ref.Kind),
		tracing.AttrGeneratorName.String(tracing.Anon("generator", ref.Name)),
	)
}

func (r *Reconciler) updateStatus(ctx context.Context, es *esv1.ExternalSecret) error {
	ctx, span := tracing.Start(ctx, spanUpdateStatus)
	err := r.Status().Update(ctx, es)
	tracing.End(span, err)
	return err
}
