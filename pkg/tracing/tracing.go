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

// Package tracing provides opt-in OpenTelemetry tracing for the controllers.
//
// Spans must never carry secret values, rendered templates, credentials, URLs or raw
// error messages. Record errors through RecordError, End or EndReconcile only, and pass
// every name chosen by a user through Anon.
package tracing

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync/atomic"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
)

const (
	// DefaultServiceName is the service.name reported when none is configured.
	DefaultServiceName = "external-secrets"

	// AnonymizeSaltEnv is read when anonymization is on and no salt is configured.
	AnonymizeSaltEnv = "ESO_OTEL_ANONYMIZE_SALT"

	scopeName        = "github.com/external-secrets/external-secrets"
	categoryError    = "error"
	categoryConflict = "k8s_conflict"
	saltBytes        = 32
	anonHexLen       = 12
)

// Attribute keys used by the controllers.
const (
	AttrNamespace          = attribute.Key("k8s.namespace.name")
	AttrControllerClass    = attribute.Key("eso.controller_class")
	AttrOutcome            = attribute.Key("eso.outcome")
	AttrErrorCategory      = attribute.Key("eso.error.category")
	AttrExternalSecretName = attribute.Key("eso.externalsecret.name")
	AttrPushSecretName     = attribute.Key("eso.pushsecret.name")
	AttrRefreshPolicy      = attribute.Key("eso.refresh_policy")
	AttrCreationPolicy     = attribute.Key("eso.creation_policy")
	AttrDataCount          = attribute.Key("eso.data_count")
	AttrDataFromCount      = attribute.Key("eso.data_from_count")
	AttrHasTemplate        = attribute.Key("eso.has_template")
	AttrStoreKind          = attribute.Key("eso.store.kind")
	AttrStoreName          = attribute.Key("eso.store.name")
	AttrStoreValid         = attribute.Key("eso.store.valid")
	AttrProviderOp         = attribute.Key("eso.provider.op")
	AttrRemoteKey          = attribute.Key("eso.remote_key")
	AttrGeneratorKind      = attribute.Key("eso.generator.kind")
	AttrGeneratorName      = attribute.Key("eso.generator.name")
	AttrWriteOp            = attribute.Key("eso.write.op")
)

// Values of AttrOutcome.
const (
	OutcomeNotFound   = "not_found"
	OutcomeDeleted    = "deleted"
	OutcomeStaleCache = "stale_cache"
	OutcomeUnmanaged  = "unmanaged"
	OutcomeSkipped    = "skipped"
	OutcomeSynced     = "synced"
	OutcomeRequeued   = "requeued"
	OutcomeConflict   = "conflict"
	OutcomeError      = categoryError
)

// Config configures tracing.
type Config struct {
	// Enabled turns tracing on.
	Enabled bool
	// Endpoint is the OTLP/gRPC collector, as host:port or as an http(s) URL.
	// If empty, the standard OTEL_EXPORTER_OTLP_* environment variables apply.
	Endpoint string
	// Insecure disables transport security towards the collector.
	Insecure bool
	// SampleRatio is the fraction of root spans to sample, clamped to [0, 1].
	SampleRatio float64
	// ServiceName is the reported service.name.
	ServiceName string
	// Anonymize replaces user-chosen names with salted hashes.
	Anonymize bool
	// AnonymizeSalt is the hash key. If empty, AnonymizeSaltEnv is used, then a random salt.
	AnonymizeSalt string
}

type settings struct {
	tracer trace.Tracer
	// salt is nil when anonymization is off.
	salt []byte
}

var (
	enabled atomic.Bool
	// current is set before enabled turns true and is kept after shutdown, so that
	// reconciles still running at that point keep anonymizing.
	current  atomic.Pointer[settings]
	noopSpan trace.Span = noop.Span{}
)

// Init sets up tracing with an OTLP/gRPC exporter. It does not wait for the collector.
// The returned function flushes pending spans and turns tracing off; it is never nil.
func Init(ctx context.Context, cfg Config) (shutdown func(context.Context) error, err error) {
	if !cfg.Enabled {
		return noopShutdown, nil
	}

	var opts []otlptracegrpc.Option
	switch {
	case strings.HasPrefix(cfg.Endpoint, "http://"), strings.HasPrefix(cfg.Endpoint, "https://"):
		// the exporter ignores an invalid URL and falls back to localhost.
		// The parse error is not returned as it repeats the URL, which can hold credentials.
		if u, err := url.Parse(cfg.Endpoint); err != nil || u.Host == "" {
			return noopShutdown, errors.New("invalid OTLP endpoint URL")
		}
		opts = append(opts, otlptracegrpc.WithEndpointURL(cfg.Endpoint))
	case cfg.Endpoint != "":
		opts = append(opts, otlptracegrpc.WithEndpoint(cfg.Endpoint))
	}
	if cfg.Insecure {
		opts = append(opts, otlptracegrpc.WithInsecure())
	}

	exporter, err := otlptracegrpc.New(ctx, opts...)
	if err != nil {
		return noopShutdown, fmt.Errorf("unable to create OTLP trace exporter: %w", err)
	}
	return InitWithExporter(cfg, exporter)
}

// InitWithExporter is Init with a caller-provided exporter; Endpoint and Insecure are ignored.
func InitWithExporter(cfg Config, exporter sdktrace.SpanExporter) (shutdown func(context.Context) error, err error) {
	if !cfg.Enabled {
		return noopShutdown, nil
	}

	var salt []byte
	if cfg.Anonymize {
		salt, err = resolveSalt(cfg.AnonymizeSalt)
		if err != nil {
			return noopShutdown, err
		}
	}

	serviceName := cfg.ServiceName
	if serviceName == "" {
		serviceName = DefaultServiceName
	}
	res := resource.NewSchemaless(attribute.String("service.name", serviceName))

	processor := &sanitizingProcessor{SpanProcessor: sdktrace.NewBatchSpanProcessor(exporter)}
	if cfg.Anonymize {
		processor.resource = res
	}

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(processor),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(clampRatio(cfg.SampleRatio)))),
		sdktrace.WithResource(res),
	)
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))

	current.Store(&settings{tracer: tp.Tracer(scopeName), salt: salt})
	enabled.Store(true)

	return func(ctx context.Context) error {
		enabled.Store(false)
		return tp.Shutdown(ctx)
	}, nil
}

func noopShutdown(context.Context) error { return nil }

func resolveSalt(configured string) ([]byte, error) {
	if configured == "" {
		configured = os.Getenv(AnonymizeSaltEnv)
	}
	if configured != "" {
		return []byte(configured), nil
	}
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("unable to generate anonymization salt: %w", err)
	}
	return salt, nil
}

func clampRatio(ratio float64) float64 {
	// written so that NaN becomes 0.
	if !(ratio > 0) { //nolint:staticcheck // ratio <= 0 is false for NaN
		return 0
	}
	return min(ratio, 1)
}

// sanitizingProcessor is the last gate before spans are queued for export.
//
// Provider SDKs (e.g. otelhttp and otelgrpc in the GCP client) start spans on the global
// TracerProvider. Those carry URLs, resource names and raw errors, so only spans
// started by this package are passed on.
type sanitizingProcessor struct {
	sdktrace.SpanProcessor
	// resource replaces the span resource if set. The SDK merges OTEL_RESOURCE_ATTRIBUTES,
	// which commonly holds pod and namespace names, into the original one.
	resource *resource.Resource
}

func (p *sanitizingProcessor) OnEnd(s sdktrace.ReadOnlySpan) {
	if s.InstrumentationScope().Name != scopeName {
		return
	}
	p.SpanProcessor.OnEnd(sanitizedSpan{ReadOnlySpan: s, resource: p.resource})
}

type sanitizedSpan struct {
	sdktrace.ReadOnlySpan
	resource *resource.Resource
}

// Events is always empty: we add no events, but a deferred span.End() makes the SDK
// add one that holds the message of an ongoing panic.
func (sanitizedSpan) Events() []sdktrace.Event { return nil }

func (s sanitizedSpan) Resource() *resource.Resource {
	if s.resource != nil {
		return s.resource
	}
	return s.ReadOnlySpan.Resource()
}

// Enabled reports whether tracing is on.
func Enabled() bool {
	return enabled.Load()
}

// Start starts a span. While tracing is off it returns ctx and a no-op span without allocating.
func Start(ctx context.Context, name string, attrs ...attribute.KeyValue) (context.Context, trace.Span) {
	if !Enabled() {
		return ctx, noopSpan
	}
	// copied so that attrs does not escape: callers would allocate it even while tracing is off.
	return current.Load().tracer.Start(ctx, name, trace.WithAttributes(append([]attribute.KeyValue(nil), attrs...)...))
}

// Anon returns val, or a salted hash of it prefixed with kind if anonymization is on.
// Equal inputs give equal hashes for as long as the salt is the same.
func Anon(kind, val string) string {
	if val == "" {
		return ""
	}
	s := current.Load()
	if s == nil || s.salt == nil {
		return val
	}
	mac := hmac.New(sha256.New, s.salt)
	mac.Write([]byte(kind + "\x00" + val))
	return kind + "-" + hex.EncodeToString(mac.Sum(nil))[:anonHexLen]
}

// SafeErrorCategory maps err to a fixed, low-cardinality category. It never returns any
// part of the error message, which can echo secret values.
func SafeErrorCategory(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, esv1.NoSecretErr):
		return "provider_no_secret"
	case errors.Is(err, context.Canceled):
		return "context_canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "context_deadline_exceeded"
	case apierrors.IsNotFound(err):
		return "k8s_not_found"
	case apierrors.IsConflict(err):
		return categoryConflict
	case apierrors.IsForbidden(err):
		return "k8s_forbidden"
	case apierrors.IsTimeout(err), apierrors.IsServerTimeout(err):
		return "k8s_timeout"
	case apierrors.IsTooManyRequests(err):
		return "k8s_too_many_requests"
	}

	var status apierrors.APIStatus
	if errors.As(err, &status) {
		return "k8s_status_" + safeReason(status.Status().Reason)
	}
	return categoryError
}

// safeReason only lets known reasons through: admission webhooks and aggregated API
// servers can put any text there.
func safeReason(reason metav1.StatusReason) string {
	switch reason { //nolint:exhaustive // the missing reasons have their own category
	case metav1.StatusReasonUnauthorized,
		metav1.StatusReasonAlreadyExists,
		metav1.StatusReasonGone,
		metav1.StatusReasonInvalid,
		metav1.StatusReasonStoreReadError,
		metav1.StatusReasonBadRequest,
		metav1.StatusReasonMethodNotAllowed,
		metav1.StatusReasonNotAcceptable,
		metav1.StatusReasonRequestEntityTooLarge,
		metav1.StatusReasonUnsupportedMediaType,
		metav1.StatusReasonInternalError,
		metav1.StatusReasonExpired,
		metav1.StatusReasonServiceUnavailable:
		return string(reason)
	default:
		return "Unknown"
	}
}

// RecordError marks the span as failed with the category of err. It does nothing if err is nil.
func RecordError(span trace.Span, err error) {
	if err == nil || !span.IsRecording() {
		return
	}
	recordCategory(span, SafeErrorCategory(err))
}

func recordCategory(span trace.Span, category string) {
	span.SetStatus(codes.Error, category)
	span.SetAttributes(AttrErrorCategory.String(category))
}

// End records err, if any, and ends the span.
func End(span trace.Span, err error) {
	RecordError(span, err)
	span.End()
}

// EndReconcile ends the root span of a reconcile. An error overrides outcome. OutcomeError
// without an error stands for a failure that is reported in the resource status only.
func EndReconcile(span trace.Span, outcome string, err error) {
	if span.IsRecording() {
		switch {
		case apierrors.IsConflict(err):
			outcome = OutcomeConflict
		case err != nil:
			outcome = OutcomeError
		}
		span.SetAttributes(AttrOutcome.String(outcome))
		if err == nil && outcome == OutcomeError {
			recordCategory(span, categoryError)
		}
	}
	End(span, err)
}
