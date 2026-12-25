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

package tracing

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
)

const secretValue = "super-secret-password-123"

// setup enables tracing for the test and returns a function that flushes and returns the exported spans.
func setup(t *testing.T, cfg Config) func() tracetest.SpanStubs {
	t.Helper()
	exporter := tracetest.NewInMemoryExporter()
	cfg.Enabled = true
	shutdown, err := InitWithExporter(cfg, exporter)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, shutdown(context.Background()))
		assert.False(t, Enabled(), "shutdown must turn tracing off")
		current.Store(nil)
	})
	return func() tracetest.SpanStubs {
		require.NoError(t, otel.GetTracerProvider().(*sdktrace.TracerProvider).ForceFlush(context.Background()))
		return exporter.GetSpans()
	}
}

func attrMap(span *tracetest.SpanStub) map[attribute.Key]string {
	out := map[attribute.Key]string{}
	for _, kv := range span.Attributes {
		out[kv.Key] = kv.Value.String()
	}
	return out
}

func TestDisabled(t *testing.T) {
	shutdown, err := Init(context.Background(), Config{Endpoint: "http://%zz", Anonymize: true})
	require.NoError(t, err)
	require.NotNil(t, shutdown)
	require.NoError(t, shutdown(context.Background()))
	assert.False(t, Enabled())

	ctx := context.Background()
	gotCtx, span := Start(ctx, "test", AttrNamespace.String("ns"))
	assert.Equal(t, ctx, gotCtx)
	assert.False(t, span.IsRecording())
	assert.False(t, span.SpanContext().IsValid())

	opErr := errors.New("failed")
	name := t.Name()
	allocs := testing.AllocsPerRun(1000, func() {
		ctx, span := Start(ctx, "test", AttrNamespace.String(Anon("ns", name)), AttrStoreName.String(Anon("store", name)))
		RecordError(span, opErr)
		End(span, nil)
		_, root := Start(ctx, "root")
		EndReconcile(root, OutcomeSynced, nil)
	})
	assert.Zero(t, allocs)
}

func TestSpans(t *testing.T) {
	spans := setup(t, Config{SampleRatio: 1, ServiceName: "my-eso"})
	assert.True(t, Enabled())

	ctx, root := Start(context.Background(), "root", AttrNamespace.String(Anon("ns", "team-a")))
	_, child := Start(ctx, "child", AttrStoreName.String("store"))
	End(child, nil)
	EndReconcile(root, OutcomeSynced, nil)

	got := spans()
	require.Len(t, got, 2)
	assert.Equal(t, "child", got[0].Name)
	assert.Equal(t, got[1].SpanContext.SpanID(), got[0].Parent.SpanID())
	assert.Equal(t, got[1].SpanContext.TraceID(), got[0].SpanContext.TraceID())
	assert.Equal(t, map[attribute.Key]string{AttrStoreName: "store"}, attrMap(&got[0]))

	assert.Equal(t, "root", got[1].Name)
	assert.False(t, got[1].Parent.IsValid())
	assert.Equal(t, map[attribute.Key]string{AttrNamespace: "team-a", AttrOutcome: OutcomeSynced}, attrMap(&got[1]))
	assert.Equal(t, codes.Unset, got[1].Status.Code)
	assert.Contains(t, got[1].Resource.Attributes(), attribute.String("service.name", "my-eso"))
}

func TestSampleRatio(t *testing.T) {
	const total = 2000
	for _, tt := range []struct {
		ratio    float64
		min, max int
	}{
		{ratio: 0},
		{ratio: -1},
		{ratio: math.NaN()},
		{ratio: 0.5, min: total / 4, max: total * 3 / 4},
		{ratio: 1, min: total, max: total},
		{ratio: 7, min: total, max: total},
	} {
		t.Run(fmt.Sprint(tt.ratio), func(t *testing.T) {
			setup(t, Config{SampleRatio: tt.ratio})
			sampled := 0
			for range total {
				ctx, root := Start(context.Background(), "root")
				_, child := Start(ctx, "child")
				assert.Equal(t, root.SpanContext().IsSampled(), child.SpanContext().IsSampled(), "children follow their parent")
				if root.SpanContext().IsSampled() {
					sampled++
				}
				child.End()
				root.End()
			}
			assert.GreaterOrEqual(t, sampled, tt.min)
			assert.LessOrEqual(t, sampled, tt.max)
		})
	}
}

func TestAnonymize(t *testing.T) {
	names := map[string]string{"ns": "acme-payments", "es": "acme-db", "store": "acme-vault", "key": "acme/prod/db"}
	hashes := func(t *testing.T, salt string) map[string]string {
		t.Helper()
		// commonly injected by platforms, and merged into the resource by the SDK.
		t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "k8s.pod.name=acme-pod")
		spans := setup(t, Config{SampleRatio: 1, Anonymize: true, AnonymizeSalt: salt})
		out := map[string]string{}
		_, span := Start(context.Background(), "root")
		for kind, name := range names {
			out[kind] = Anon(kind, name)
			assert.Regexp(t, regexp.MustCompile("^"+kind+"-[0-9a-f]{12}$"), out[kind])
			assert.Equal(t, out[kind], Anon(kind, name), "must be deterministic")
			span.SetAttributes(attribute.String(kind, out[kind]))
		}
		assert.Empty(t, Anon("ns", ""))
		assert.NotEqual(t, Anon("ns", "x")[len("ns-"):], Anon("es", "x")[len("es-"):], "kinds must not be linkable")
		span.End()

		got := spans()
		require.Len(t, got, 1)
		assert.NotContains(t, fmt.Sprintf("%+v", got), "acme")
		assert.Equal(t, []attribute.KeyValue{attribute.String("service.name", DefaultServiceName)}, got[0].Resource.Attributes())
		return out
	}

	var saltA, saltB, random1, random2, env map[string]string
	t.Run("salt a", func(t *testing.T) { saltA = hashes(t, "a") })
	t.Run("salt a again", func(t *testing.T) { assert.Equal(t, saltA, hashes(t, "a")) })
	t.Run("salt b", func(t *testing.T) { saltB = hashes(t, "b") })
	t.Run("random", func(t *testing.T) { random1 = hashes(t, "") })
	t.Run("random again", func(t *testing.T) { random2 = hashes(t, "") })
	t.Run("salt from env", func(t *testing.T) {
		t.Setenv(AnonymizeSaltEnv, "a")
		env = hashes(t, "")
		current.Store(nil)
	})
	assert.Equal(t, saltA, env)
	for kind := range names {
		assert.NotEqual(t, saltA[kind], saltB[kind])
		assert.NotEqual(t, random1[kind], random2[kind])
	}
}

func TestAnonymizeAfterShutdown(t *testing.T) {
	shutdown, err := InitWithExporter(Config{Enabled: true, Anonymize: true}, tracetest.NewInMemoryExporter())
	require.NoError(t, err)
	t.Cleanup(func() { current.Store(nil) })
	require.NoError(t, shutdown(context.Background()))
	assert.NotContains(t, Anon("ns", "acme"), "acme")
}

func TestErrorsDoNotLeak(t *testing.T) {
	spans := setup(t, Config{SampleRatio: 1})
	err := fmt.Errorf("template failed: %w", errors.New("bad value: "+secretValue))

	_, span := Start(context.Background(), "record")
	RecordError(span, err)
	span.End()
	_, span = Start(context.Background(), "end")
	End(span, err)
	_, span = Start(context.Background(), "reconcile")
	EndReconcile(span, OutcomeSynced, err)

	got := spans()
	require.Len(t, got, 3)
	for i := range got {
		assert.Equal(t, sdktrace.Status{Code: codes.Error, Description: "error"}, got[i].Status)
		assert.Equal(t, "error", attrMap(&got[i])[AttrErrorCategory])
		assert.Empty(t, got[i].Events)
	}
	assert.Equal(t, OutcomeError, attrMap(&got[2])[AttrOutcome], "an error overrides the outcome")
	assert.NotContains(t, fmt.Sprintf("%+v", got), secretValue)
}

// A deferred span.End() makes the SDK record the message of an ongoing panic.
func TestPanicsDoNotLeak(t *testing.T) {
	spans := setup(t, Config{SampleRatio: 1})
	assert.Panics(t, func() {
		_, span := Start(context.Background(), "panics")
		defer span.End()
		panic("bad value: " + secretValue)
	})
	got := spans()
	require.Len(t, got, 1)
	assert.Empty(t, got[0].Events)
	assert.NotContains(t, fmt.Sprintf("%+v", got), secretValue)
}

// Provider SDKs use the global TracerProvider, and their spans hold URLs and raw errors.
func TestForeignSpansAreDropped(t *testing.T) {
	spans := setup(t, Config{SampleRatio: 1})
	ctx, span := Start(context.Background(), "ours")
	_, foreign := otel.Tracer("go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp").
		Start(ctx, "HTTP GET", trace.WithAttributes(attribute.String("url.full", "https://example.com/?token="+secretValue)))
	foreign.RecordError(errors.New(secretValue))
	foreign.End()
	span.End()

	got := spans()
	require.Len(t, got, 1)
	assert.Equal(t, "ours", got[0].Name)
	assert.NotContains(t, fmt.Sprintf("%+v", got), secretValue)
}

func TestSafeErrorCategory(t *testing.T) {
	gr := schema.GroupResource{Resource: "secrets"}
	for want, err := range map[string]error{
		"":                          nil,
		"error":                     errors.New(secretValue),
		"provider_no_secret":        esv1.NoSecretErr,
		"context_canceled":          context.Canceled,
		"context_deadline_exceeded": context.DeadlineExceeded,
		"k8s_not_found":             apierrors.NewNotFound(gr, secretValue),
		"k8s_conflict":              apierrors.NewConflict(gr, secretValue, errors.New(secretValue)),
		"k8s_forbidden":             apierrors.NewForbidden(gr, secretValue, errors.New(secretValue)),
		"k8s_timeout":               apierrors.NewServerTimeout(gr, "get", 1),
		"k8s_too_many_requests":     apierrors.NewTooManyRequests(secretValue, 1),
		"k8s_status_AlreadyExists":  apierrors.NewAlreadyExists(gr, secretValue),
		// a webhook can return any text as the reason.
		"k8s_status_Unknown": &apierrors.StatusError{ErrStatus: metav1.Status{Reason: secretValue}},
	} {
		t.Run(want, func(t *testing.T) {
			assert.Equal(t, want, SafeErrorCategory(err))
			if err != nil {
				assert.Equal(t, want, SafeErrorCategory(fmt.Errorf("wrapped: %w", err)))
			}
		})
	}
}

func TestEndReconcileOutcome(t *testing.T) {
	spans := setup(t, Config{SampleRatio: 1})
	for _, tt := range []struct {
		outcome string
		err     error
	}{
		{outcome: OutcomeConflict},
		{outcome: OutcomeError},
		{outcome: OutcomeError, err: apierrors.NewConflict(schema.GroupResource{}, "x", errors.New("x"))},
	} {
		_, span := Start(context.Background(), "root")
		EndReconcile(span, tt.outcome, tt.err)
	}
	got := spans()
	require.Len(t, got, 3)
	assert.Equal(t, OutcomeConflict, attrMap(&got[0])[AttrOutcome])
	assert.Equal(t, codes.Unset, got[0].Status.Code)
	assert.Equal(t, OutcomeError, attrMap(&got[1])[AttrOutcome])
	assert.Equal(t, codes.Error, got[1].Status.Code)
	assert.Equal(t, OutcomeConflict, attrMap(&got[2])[AttrOutcome])
	assert.Equal(t, "k8s_conflict", got[2].Status.Description)
}

func TestInit(t *testing.T) {
	for _, endpoint := range []string{"", "localhost:4317", "http://localhost:4317", "https://localhost:4317"} {
		t.Run(endpoint, func(t *testing.T) {
			shutdown, err := Init(context.Background(), Config{Enabled: true, Endpoint: endpoint, Insecure: true})
			require.NoError(t, err)
			assert.True(t, Enabled())
			require.NoError(t, shutdown(context.Background()))
			assert.False(t, Enabled())
		})
	}

	shutdown, err := Init(context.Background(), Config{Enabled: true, Endpoint: "https://user:" + secretValue + "@%zz"})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), secretValue)
	assert.False(t, Enabled())
	require.NoError(t, shutdown(context.Background()))
}

func BenchmarkStartDisabled(b *testing.B) {
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		_, span := Start(ctx, "test", AttrNamespace.String(Anon("ns", "name")))
		End(span, nil)
	}
}
