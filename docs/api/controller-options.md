---
hide:
  - toc
---

# Controller Options

The external-secrets binary includes three components: `core controller`, `certcontroller` and `webhook`.

## Core Controller Flags

The core controller is invoked without a subcommand and can be configured with the following flags:

| Name                                          | Type     | Default | Description                                                                                                                                                        |
|-----------------------------------------------|----------|---------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `--client-burst`                              | int      | 100     | Maximum Burst allowed to be passed to rest.Client                                                                                                                  |
| `--client-qps`                                | float32  | 50      | QPS configuration to be passed to rest.Client                                                                                                                      |
| `--concurrent`                                | int      | 1       | The number of concurrent reconciles.                                                                                                                               |
| `--controller-class`                          | string   | default | The controller is instantiated with a specific controller name and filters ES based on this property                                                               |
| `--enable-cluster-external-secret-reconciler` | boolean  | true    | Enables the cluster external secret reconciler. Until 4.0, it also removes the finalizers that releases before 3.0 set on namespaces and ClusterExternalSecrets, see the [migration guide for 3.0](../guides/migration-3.0.md). |
| `--enable-cluster-store-reconciler`           | boolean  | true    | Enables the cluster store 
reconciler.                                                                                        
| `--enable-secret-store-reconciler`            | boolean  | true    | Enables the secret store reconciler                                      |
| `--enable-push-secret-reconciler`             | boolean  | true    | Enables the push secret reconciler.                                                                                                                                |
| `--enable-cluster-push-secret-reconciler`     | boolean  | true    | Enables the cluster push secret reconciler.                                                                                                                        |
| `--enable-secrets-caching`                    | boolean  | false   | Enable secrets caching for ALL secrets in the cluster (WARNING: can increase memory usage).                                                                        |
| `--enable-configmaps-caching`                 | boolean  | false   | Enable configmaps caching for ALL configmaps in the cluster (WARNING: can increase memory usage).                                                                  |
| `--enable-managed-secrets-caching`            | boolean  | true    | Enable secrets caching for secrets managed by an ExternalSecret.                                                                                                   |
| `--enable-flood-gate`                         | boolean  | true    | Enable flood gate. External secret will be reconciled only if the ClusterStore or Store have an healthy or unknown state.                                          |
| `--enable-extended-metric-labels`             | boolean  | true    | Enable recommended kubernetes annotations as labels in metrics.                                                                                                    |
| `--enable-leader-election`                    | boolean  | false   | Enable leader election for controller manager. Enabling this will ensure there is only one active controller manager.                                              |
| `--enable-vault-token-cache`                   | boolean  | false   | Enable Vault token cache. External secrets will reuse the Vault token without creating a new one on each request.                                                |
| `--vault-token-cache-size`                     | int      | 0       | Maximum size of Vault token cache. Only used if --enable-vault-token-cache is set.                                                                                |
| `--enable-dvls-client-cache`                  | boolean  | false   | Enable DVLS client cache. Stores that share a server and application credentials reuse one DVLS session instead of logging in on each reconciliation. |
| `--dvls-client-cache-size`                    | int      | 1024    | Maximum size of the DVLS client cache. Only used if --enable-dvls-client-cache is set.                                                                            |
| `--experimental-enable-aws-session-cache`     | boolean  | false   | DEPRECATED: this flag is no longer used and will be removed since aws sdk v2 has its own session cache.                                                            |
| `--help`                                      |          |         | help for external-secrets                                                                                                                                          |
| `--loglevel`                                  | string   | info    | loglevel to use, one of: debug, info, warn, error, dpanic, panic, fatal                                                                                            |
| `--zap-time-encoding`                         | string   | epoch   | time encoding to use, one of: epoch, millis, nano, iso8601, rfc3339, rfc3339nano                                                                                   |
| `--live-addr`                                 | string   | :8082   | The address the live endpoint binds to                                                                                                                             |
| `--metrics-addr`                              | string   | :8080   | The address the metric endpoint binds to.                                                                                                                          |
| `--namespace`                                 | string   | -       | watch external secrets scoped in the provided namespace only. ClusterSecretStore can be used but only work if it doesn't reference resources from other namespaces |
| `--store-requeue-interval`                    | duration | 5m0s    | Default Time duration between reconciling (Cluster)SecretStores                                                                                                    |
| `--status-refresh-flush-interval`             | duration | 0s      | How old `status.refreshTime` of an ExternalSecret may get before a refresh that changed nothing else writes it again, see [below](#status-refresh-time). `0` (default) writes it on every refresh. |
| `--provider-coalesce-ttl`                     | duration | 0s      | Maximum age of a coalesced provider GET response shared across periodic refreshes of identical requests. `0` (default) disables cross-reconcile coalescing.                                          |
| `--enable-http2`                              | boolean  | false   | If set, HTTP/2 will be enabled for the metrics server                                                                                                              |
| `--metrics-secure`                            | boolean  | false   | Enable HTTPS for the metrics endpoint.                                                                                                                             |
| `--tls-ciphers`                               | string   |         | comma separated list of tls ciphers allowed for the metrics server. This does not apply to TLS 1.3 as the ciphers are selected automatically. Insecure suites are rejected. Available suites: https://pkg.go.dev/crypto/tls#CipherSuites |
| `--tls-min-version`                           | string   | Go default | minimum version of TLS supported for the metrics server (`1.2` or `1.3`).                                                                                       |
| `--tls-curve-preferences`                     | strings  |         | comma separated list of TLS key exchange curves allowed for the metrics server. Use names like X25519, CurveP256, CurveP384, CurveP521, or a decimal CurveID. If omitted, Go defaults are used. |
| `--enable-otel-tracing`                       | boolean  | false   | Enable OpenTelemetry tracing of reconciles, exported with OTLP over gRPC. See [Tracing](#tracing).                                                                 |
| `--otel-endpoint`                             | string   |         | OTLP/gRPC collector endpoint, as `host:port` or as an `http(s)://` URL. If empty, `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` and `OTEL_EXPORTER_OTLP_ENDPOINT` are used. |
| `--otel-insecure`                             | boolean  | false   | Disable TLS for the connection to the OTLP collector.                                                                                                              |
| `--otel-sample-ratio`                         | float64  | 1       | Fraction of reconciles to trace, from 0 to 1. Values outside of this range are clamped.                                                                            |
| `--otel-service-name`                         | string   | external-secrets | The `service.name` reported in traces.                                                                                                                             |
| `--otel-anonymize`                            | boolean  | false   | Replace the names of namespaces, resources, stores, controller classes and remote keys in traces with salted hashes.                                               |
| `--otel-anonymize-salt`                       | string   |         | Salt for `--otel-anonymize`. If empty, the `ESO_OTEL_ANONYMIZE_SALT` environment variable is used, or a random salt per process.                                   |

### Status refresh time

A refresh that finds the target Secret up to date changes nothing but `status.refreshTime`. By default (`--status-refresh-flush-interval=0`), the controller writes `status.refreshTime` on every refresh. When set to a positive duration (for example, `5m`), to save a write to the Kubernetes API for each no-op refresh, the controller keeps the time of such a refresh in memory, and only writes it once the stored value is older than `--status-refresh-flush-interval`. `status.refreshTime` can then lag behind the last refresh by up to that interval plus the `refreshInterval`. ExternalSecrets with a `refreshInterval` of at least the flush interval are not affected, and neither are generic targets.

How often the provider is queried does not change. Any other change is still written immediately, such as an updated Secret, a changed ExternalSecret, or an error. The times in memory are lost when the controller restarts, so an ExternalSecret can refresh once earlier than its `refreshInterval` after a restart.

Leave the flag at `0` if you monitor `status.refreshTime` and need it to be exact.

### Debug-level logging

Setting `--loglevel=debug` (Helm: `log.level: debug`) enables additional log lines that are suppressed at the default `info` level. These include:

- **Secret deletion** -- logged when the controller deletes a managed Secret because the provider returned no data and `DeletionPolicy=Delete` is set. Fields: `secret`, `namespace`, `reason`.
- **Managed secret cleanup** -- logged when a managed Secret is deleted because its owning ExternalSecret was deleted. Fields: `secret`, `namespace`, `reason`.
- **Orphaned secret cleanup** -- logged when an orphaned Secret is deleted. Fields: `secret`, `namespace`.
- **Secret data key diff** -- logged after every update where data keys actually changed (keys added, updated, removed, or emptied). Only key names are logged, never their values. Fields: `secret`, `namespace`, `added`, `updated`, `removed`, `emptied`.
- **ExternalSecret template render** -- logs `template render started` and `template render finished` for Secret and generic targets, with the ExternalSecret namespace/name but no template or secret values. An unmatched start in the previous pod's logs can help locate a render interrupted by an OOM kill, but logs may not flush before the process dies and multiple renders can run concurrently.

These messages can be used to build alerting rules on destructive operations. The diff computation is skipped entirely when debug logging is not enabled, so there is no performance impact at the default log level.

### Tracing

With `--enable-otel-tracing`, every reconcile of an ExternalSecret, PushSecret, SecretStore or ClusterSecretStore is exported as a trace. For ExternalSecrets it has child spans for the main steps, such as provider calls, templating and Kubernetes writes. Tracing is off by default.

```yaml
extraArgs:
  enable-otel-tracing: true
  otel-endpoint: otel-collector.observability:4317
  otel-insecure: true
  otel-anonymize: true
```

Traces never contain secret values, rendered templates, credentials or error messages. Errors are reported as a category, such as `k8s_forbidden` or `provider_no_secret`. Spans created by provider SDKs are not exported.

Traces do contain the names of namespaces, resources and stores, and the remote keys of secrets. With `--otel-anonymize` these are replaced with hashes such as `ns-3f9a1c0b7d42`. The `service.name` is not hashed, and `OTEL_RESOURCE_ATTRIBUTES` is ignored in this mode because it commonly holds pod and namespace names.

The same name always gives the same hash within a process. To compare traces of several instances or across restarts, give them the same salt. Use a long random value and keep it secret: anyone who has it can check guesses of the original names. Prefer the `ESO_OTEL_ANONYMIZE_SALT` environment variable, set from a Secret, because flags are visible in the pod spec.

## Cert Controller Flags

| Name                       | Type     | Default                  | Descripton                                                                                                            |
|----------------------------|----------|--------------------------|-----------------------------------------------------------------------------------------------------------------------|
| `--crd-requeue-interval`   | duration | 5m0s                     | Time duration between reconciling CRDs for new certs                                                                  |
| `--enable-leader-election` | boolean  | false                    | Enable leader election for controller manager. Enabling this will ensure there is only one active controller manager. |
| `--healthz-addr`           | string   | :8081                    | The address the health endpoint binds to.                                                                             |
| `--help`                   |          |                          | help for certcontroller                                                                                               |
| `--loglevel`               | string   | info                     | loglevel to use, one of: debug, info, warn, error, dpanic, panic, fatal                                               |
| `--zap-time-encoding`      | string   | epoch                    | time encoding to use, one of: epoch, millis, nano, iso8601, rfc3339, rfc3339nano                                      |
| `--metrics-addr`           | string   | :8080                    | The address the metric endpoint binds to.                                                                             |
| `--secret-name`            | string   | external-secrets-webhook | Secret to store certs for webhook                                                                                     |
| `--secret-namespace`       | string   | default                  | namespace of the secret to store certs                                                                                |
| `--service-name`           | string   | external-secrets-webhook | Webhook service name                                                                                                  |
| `--service-namespace`      | string   | default                  | Webhook service namespace                                                                                             |
| `--enable-http2`           | boolean  | false                    | If set, HTTP/2 will be enabled for the metrics server                                                                 |
| `--metrics-secure`         | boolean  | false                    | Enable HTTPS for the metrics endpoint.                                                                                |
| `--tls-ciphers`            | string   |                          | comma separated list of tls ciphers allowed for the metrics server. This does not apply to TLS 1.3 as the ciphers are selected automatically. Insecure suites are rejected. Available suites: https://pkg.go.dev/crypto/tls#CipherSuites |
| `--tls-min-version`        | string   | Go default               | minimum version of TLS supported for the metrics server (`1.2` or `1.3`).                                             |
| `--tls-curve-preferences`  | strings  |                          | comma separated list of TLS key exchange curves allowed for the metrics server. Use names like X25519, CurveP256, CurveP384, CurveP521, or a decimal CurveID. If omitted, Go defaults are used. |

## Serving TLS Policy

The controller, certcontroller, and webhook use the same TLS settings. The webhook always serves TLS; metrics TLS settings apply only when `--metrics-secure=true`. All three validate these flags at startup, even when metrics are served over plain HTTP, so an invalid value stops every component. These settings do not affect outbound provider connections.

- Unset TLS flags leave Go's defaults unchanged, including its current minimum of TLS 1.2 and automatic cipher-suite and key-exchange selection. Prefer these defaults unless you need a specific security profile.
- `--tls-min-version` accepts only `1.2` or `1.3`. **Breaking change:** TLS 1.0 and 1.1 are rejected. Remove those overrides to use Go defaults, or set `1.2` or `1.3` explicitly.
- `--tls-ciphers` accepts only suites returned by [`tls.CipherSuites()`](https://pkg.go.dev/crypto/tls#CipherSuites), excluding suites Go marks insecure. It configures TLS 1.2 only; Go selects TLS 1.3 suites automatically.
- With `--enable-http2=true`, Go refuses any HTTP/2 connection negotiated with a cipher that HTTP/2 forbids (the `_CBC_SHA` suites), so a custom list made only of those refuses TLS 1.2 clients that negotiate HTTP/2.
- `--tls-curve-preferences` restricts key exchange to the listed curves. An entry is a curve name as Go prints it (`X25519`, `CurveP256`, `X25519MLKEM768`), its decimal ID (`29`, `23`, `4588`), or one of the aliases `P-256`, `P256`, `P-384`, `P384`, `P-521`, `P521`.
    - ESO keeps no list of curves. Any curve known to the Go toolchain that built ESO is accepted, so a curve added by a newer Go becomes selectable without an ESO change.
    - An entry Go does not know stops startup. Go itself ignores such an entry silently, and a list without any known curve would start a listener that fails every handshake.
    - A valid list can still lock clients out, and ESO cannot detect that. Post-quantum curves work with TLS 1.3 only, so a list holding only those refuses TLS 1.2 clients. Go clients such as the Kubernetes API server do not offer `MLKEM1024` by default, so a list holding only `MLKEM1024` refuses them.
    - Go already negotiates the hybrid post-quantum curves `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` by default. Set this flag to restrict the set, or to enable `MLKEM1024`, which Go implements but leaves off by default.
    - Blank entries are ignored. The order does not matter: Go applies its own preference order.

The Helm values `tls.*` apply globally; `webhook.tls.*` and `certController.tls.*` provide component overrides. No separate legacy TLS compatibility mode is provided.

## Webhook Flags

| Name                   | Type     | Default                               | Description                                                                                                                                                                                                                                                                                                                                                                                                              |
|------------------------|----------|---------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `--cert-dir`           | string   | /tmp/k8s-webhook-server/serving-certs | path to check for certs                                                                                                                                                                                                                                                                                                                                                                                                  |
| `--check-interval`     | duration | 5m0s                                  | certificate check interval                                                                                                                                                                                                                                                                                                                                                                                               |
| `--dns-name`           | string   | localhost                             | DNS name to validate certificates with                                                                                                                                                                                                                                                                                                                                                                                   |
| `--healthz-addr`       | string   | :8081                                 | The address the health endpoint binds to.                                                                                                                                                                                                                                                                                                                                                                                |
| `--help`               |          |                                       | help for webhook                                                                                                                                                                                                                                                                                                                                                                                                         |
| `--loglevel`           | string   | info                                  | loglevel to use, one of: debug, info, warn, error, dpanic, panic, fatal                                                                                                                                                                                                                                                                                                                                                  |
| `--zap-time-encoding`  | string   | epoch                                 | time encoding to use, one of: epoch, millis, nano, iso8601, rfc3339, rfc3339nano                                                                                                                                                                                                                                                                                                                                         |
| `--lookahead-interval` | duration | 2160h0m0s (90d)                       | certificate check interval                                                                                                                                                                                                                                                                                                                                                                                               |
| `--metrics-addr`       | string   | :8080                                 | The address the metric endpoint binds to.                                                                                                                                                                                                                                                                                                                                                                                |
| `--port`               | number   | 10250                                 | Port number that the webhook server will serve.                                                                                                                                                                                                                                                                                                                                                                          |
| `--tls-ciphers`        | string   |                                       | comma separated list of tls ciphers allowed. This does not apply to TLS 1.3 as the ciphers are selected automatically. The order of this list does not give preference to the ciphers, the ordering is done automatically. Insecure suites are rejected. Available suites: https://pkg.go.dev/crypto/tls#CipherSuites. E.g. 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256' |
| `--tls-min-version`    | string   | Go default                            | minimum version of TLS supported (`1.2` or `1.3`).                                                                                                                                                                                                                                                                                                                                                                                        |
| `--tls-curve-preferences` | strings |                                    | comma separated list of TLS key exchange curves allowed for the webhook and metrics servers. Use names like X25519, CurveP256, CurveP384, CurveP521, or a decimal CurveID. If omitted, Go defaults are used. |
| `--metrics-secure`     | boolean  | false                                 | Enable HTTPS for the metrics endpoint. |
| `--enable-http2`       | boolean  | false                                 | If set, HTTP/2 will be enabled for the metrics and webhook servers                                                                                                                                                                                                                                                                                                                                                       |
