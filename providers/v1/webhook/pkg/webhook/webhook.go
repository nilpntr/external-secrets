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

package webhook

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"sync"
	tpl "text/template"

	"github.com/Azure/go-ntlmssp"
	"github.com/PaesslerAG/jsonpath"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"
	"github.com/external-secrets/external-secrets/runtime/esutils"
	"github.com/external-secrets/external-secrets/runtime/metrics"
	"github.com/external-secrets/external-secrets/runtime/template/v2"
)

const (
	sharedTransportMaxIdleConns        = 256
	sharedTransportMaxIdleConnsPerHost = 64
	maxCachedCATransports              = 64

	webhookTemplateCacheMaxEntries = 1024
	webhookTemplateCacheMaxBytes   = 16 * 1024
)

var (
	defaultTransportMu     sync.Mutex
	sharedDefaultTransport *http.Transport

	caTransportCache     = newCATransportLRU(maxCachedCATransports)
	webhookTemplateCache = newWebhookTemplateLRU(webhookTemplateCacheMaxEntries, webhookTemplateCacheMaxBytes)
)

type webhookTemplateCacheEntry struct {
	source string
	tmpl   *tpl.Template
}

type webhookTemplateLRU struct {
	maxEntries int
	maxBytes   int
	mu         sync.Mutex
	lru        *list.List
	entries    map[string]*list.Element
}

func newWebhookTemplateLRU(maxEntries, maxBytes int) *webhookTemplateLRU {
	return &webhookTemplateLRU{
		maxEntries: maxEntries,
		maxBytes:   maxBytes,
		lru:        list.New(),
		entries:    make(map[string]*list.Element),
	}
}

func parseWebhookTemplate(src string) (*tpl.Template, error) {
	t := tpl.New("webhooktemplate")
	if funcs := template.FuncsFor(src); len(funcs) > 0 {
		t = t.Funcs(funcs)
	}
	return t.Parse(src)
}

func (c *webhookTemplateLRU) getOrParse(src string) (*tpl.Template, error) {
	if c.maxEntries <= 0 || len(src) > c.maxBytes {
		return parseWebhookTemplate(src)
	}

	c.mu.Lock()
	if elem, ok := c.entries[src]; ok {
		c.lru.MoveToFront(elem)
		parsed := elem.Value.(*webhookTemplateCacheEntry).tmpl
		c.mu.Unlock()
		return parsed, nil
	}
	c.mu.Unlock()

	parsed, err := parseWebhookTemplate(src)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	if elem, ok := c.entries[src]; ok {
		c.lru.MoveToFront(elem)
		existing := elem.Value.(*webhookTemplateCacheEntry).tmpl
		c.mu.Unlock()
		return existing, nil
	}
	elem := c.lru.PushFront(&webhookTemplateCacheEntry{
		source: src,
		tmpl:   parsed,
	})
	c.entries[src] = elem
	for c.lru.Len() > c.maxEntries {
		back := c.lru.Back()
		if back == nil {
			break
		}
		entry := back.Value.(*webhookTemplateCacheEntry)
		delete(c.entries, entry.source)
		c.lru.Remove(back)
	}
	c.mu.Unlock()

	return parsed, nil
}

func (c *webhookTemplateLRU) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}

type caTransportEntry struct {
	key       [32]byte
	transport *http.Transport
}

type caTransportLRU struct {
	maxEntries int
	mu         sync.Mutex
	lru        *list.List
	entries    map[[32]byte]*list.Element
}

func newCATransportLRU(maxEntries int) *caTransportLRU {
	return &caTransportLRU{
		maxEntries: maxEntries,
		lru:        list.New(),
		entries:    make(map[[32]byte]*list.Element),
	}
}

func (c *caTransportLRU) getOrCreate(caPEM []byte) (*http.Transport, error) {
	key := sha256.Sum256(caPEM)

	c.mu.Lock()
	if elem, ok := c.entries[key]; ok {
		c.lru.MoveToFront(elem)
		tr := elem.Value.(*caTransportEntry).transport
		c.mu.Unlock()
		return tr, nil
	}
	c.mu.Unlock()

	caCertPool := x509.NewCertPool()
	if !caCertPool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("failed to append cabundle")
	}

	transport, err := esutils.CloneDefaultHTTPTransport()
	if err != nil {
		return nil, err
	}
	transport.MaxIdleConns = sharedTransportMaxIdleConns
	transport.MaxIdleConnsPerHost = sharedTransportMaxIdleConnsPerHost
	transport.TLSClientConfig = &tls.Config{
		RootCAs:       caCertPool,
		Renegotiation: tls.RenegotiateOnceAsClient,
	}

	var evicted []*http.Transport
	c.mu.Lock()
	if elem, ok := c.entries[key]; ok {
		c.lru.MoveToFront(elem)
		tr := elem.Value.(*caTransportEntry).transport
		c.mu.Unlock()
		return tr, nil
	}
	elem := c.lru.PushFront(&caTransportEntry{
		key:       key,
		transport: transport,
	})
	c.entries[key] = elem
	for c.lru.Len() > c.maxEntries {
		back := c.lru.Back()
		if back == nil {
			break
		}
		entry := back.Value.(*caTransportEntry)
		delete(c.entries, entry.key)
		c.lru.Remove(back)
		evicted = append(evicted, entry.transport)
	}
	c.mu.Unlock()

	for _, tr := range evicted {
		tr.CloseIdleConnections()
	}

	return transport, nil
}

func getSharedDefaultTransport() (*http.Transport, error) {
	defaultTransportMu.Lock()
	defer defaultTransportMu.Unlock()

	if sharedDefaultTransport != nil {
		return sharedDefaultTransport, nil
	}
	transport, err := esutils.CloneDefaultHTTPTransport()
	if err != nil {
		return nil, err
	}
	transport.ForceAttemptHTTP2 = true
	transport.MaxIdleConns = sharedTransportMaxIdleConns
	transport.MaxIdleConnsPerHost = sharedTransportMaxIdleConnsPerHost
	sharedDefaultTransport = transport
	return sharedDefaultTransport, nil
}

// Webhook implements functionality to interact with webhook endpoints
// to retrieve and push secrets.
type Webhook struct {
	Kube             client.Client
	Namespace        string
	StoreKind        string
	HTTP             *http.Client
	EnforceLabels    bool
	ClusterScoped    bool
	EnableCoalescing bool

	caHash        [32]byte
	hasCAHash     bool
	coalescer     *webhookCoalescer
	secretCacheMu sync.Mutex
	secretCache   map[client.ObjectKey]*corev1.Secret
}

func (w *Webhook) getStoreSecret(ctx context.Context, ref esmeta.SecretKeySelector) (*corev1.Secret, error) {
	ke := client.ObjectKey{
		Name:      ref.Name,
		Namespace: w.Namespace,
	}
	if w.ClusterScoped {
		if ref.Namespace == nil {
			return nil, fmt.Errorf("no namespace on ClusterScoped webhook secret %s", ref.Name)
		}
		ke.Namespace = *ref.Namespace
	}

	w.secretCacheMu.Lock()
	defer w.secretCacheMu.Unlock()

	if secret, ok := w.secretCache[ke]; ok {
		return secret, nil
	}

	secret := &corev1.Secret{}
	if err := w.Kube.Get(ctx, ke, secret); err != nil {
		return nil, fmt.Errorf("failed to get clustersecretstore webhook secret %s: %w", ref.Name, err)
	}
	if w.EnforceLabels {
		expected, ok := secret.Labels["external-secrets.io/type"]
		if !ok {
			return nil, errors.New("secret does not contain needed label 'external-secrets.io/type: webhook'. Update secret label to use it with webhook")
		}
		if expected != "webhook" {
			return nil, errors.New("secret type is not 'webhook'")
		}
	}
	if w.secretCache == nil {
		w.secretCache = make(map[client.ObjectKey]*corev1.Secret, 1)
	}
	w.secretCache[ke] = secret
	return secret, nil
}

// isSimpleJSONPath reports whether path is a simple dotted identifier path
// such as "$.value" or "$.data.password" (starts with "$." and contains only
// ASCII letters, digits, '_', and '.' with no empty segments).
func isSimpleJSONPath(path string) bool {
	if len(path) < 3 || path[0] != '$' || path[1] != '.' {
		return false
	}
	segStart := true
	for i := 2; i < len(path); i++ {
		c := path[i]
		if c == '.' {
			if segStart {
				return false
			}
			segStart = true
			continue
		}
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if segStart {
			if !isLetter {
				return false
			}
			segStart = false
			continue
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return !segStart
}

// GetJSONPath evaluates a JSONPath expression against unmarshaled JSON data.
// For simple dotted identifier paths (e.g. "$.value", "$.data.password"), it walks
// map[string]any directly without invoking PaesslerAG/jsonpath, falling back to
// jsonpath.Get for any other expression or non-map intermediate value.
func GetJSONPath(path string, data any) (any, error) {
	if !isSimpleJSONPath(path) {
		return jsonpath.Get(path, data)
	}

	cur := data
	rest := path[2:]
	for {
		m, ok := cur.(map[string]any)
		if !ok {
			return jsonpath.Get(path, data)
		}
		dot := strings.IndexByte(rest, '.')
		if dot < 0 {
			val, exists := m[rest]
			if !exists {
				return nil, fmt.Errorf("unknown key %s", rest)
			}
			return val, nil
		}
		seg := rest[:dot]
		val, exists := m[seg]
		if !exists {
			return nil, fmt.Errorf("unknown key %s", seg)
		}
		cur = val
		rest = rest[dot+1:]
	}
}

// GetSecretMap retrieves a secret from a webhook endpoint and processes
// the response as a map of key-value pairs.
func (w *Webhook) GetSecretMap(ctx context.Context, provider *Spec, ref *esv1.ExternalSecretDataRemoteRef) (map[string][]byte, error) {
	result, err := w.GetWebhookData(ctx, provider, ref)
	if err != nil {
		return nil, err
	}
	return parseSecretMap(provider, result)
}

// GetSecretMapWithTemplateData retrieves a secret from a webhook endpoint using
// precomputed template data and processes the response as a map of key-value pairs.
func (w *Webhook) GetSecretMapWithTemplateData(ctx context.Context, provider *Spec, escapedData, rawData map[string]map[string]string) (map[string][]byte, error) {
	result, err := w.GetWebhookDataWithTemplateData(ctx, provider, escapedData, rawData)
	if err != nil {
		return nil, err
	}
	return parseSecretMap(provider, result)
}

func parseSecretMap(provider *Spec, result []byte) (map[string][]byte, error) {
	// We always want json here, so just parse it out
	jsondata := any(nil)
	if err := json.Unmarshal(result, &jsondata); err != nil {
		return nil, fmt.Errorf("failed to parse response json: %w", err)
	}
	// Get subdata via jsonpath, if given
	var err error
	if provider.Result.JSONPath != "" {
		jsondata, err = GetJSONPath(provider.Result.JSONPath, jsondata)
		if err != nil {
			return nil, fmt.Errorf("failed to get response path %s: %w", provider.Result.JSONPath, err)
		}
	}
	// If the value is a string, try to parse it as json
	jsonstring, ok := jsondata.(string)
	if ok {
		// This could also happen if the response was a single json-encoded string
		// but that is an extremely unlikely scenario
		if err := json.Unmarshal([]byte(jsonstring), &jsondata); err != nil {
			return nil, fmt.Errorf("failed to parse response json from jsonpath: %w", err)
		}
	}
	// Use the data as a key-value map
	jsonvalue, ok := jsondata.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("failed to get response (wrong type: %T)", jsondata)
	}
	// Change the map of generic objects to a map of byte arrays
	values := make(map[string][]byte)
	for rKey := range jsonvalue {
		values[rKey], err = esutils.GetByteValueFromMap(jsonvalue, rKey)
		if err != nil {
			return nil, fmt.Errorf("failed to get response for key '%s': %w", rKey, err)
		}
	}
	return values, nil
}

// PrepareTemplateData fetches store secrets once and returns both URL-escaped and raw template data maps.
func (w *Webhook) PrepareTemplateData(ctx context.Context, ref *esv1.ExternalSecretDataRemoteRef, secrets []Secret) (escapedData, rawData map[string]map[string]string, err error) {
	secretData := make(map[string]map[string]string, len(secrets))
	if err := w.getTemplatedSecrets(ctx, secrets, secretData); err != nil {
		return nil, nil, err
	}

	escapedData = make(map[string]map[string]string, len(secretData)+1)
	rawData = make(map[string]map[string]string, len(secretData)+1)
	if ref != nil {
		escapedData["remoteRef"] = map[string]string{
			"key":       url.QueryEscape(ref.Key),
			"version":   url.QueryEscape(ref.Version),
			"property":  url.QueryEscape(ref.Property),
			"namespace": w.Namespace,
		}
		rawData["remoteRef"] = map[string]string{
			"key":       ref.Key,
			"version":   ref.Version,
			"property":  ref.Property,
			"namespace": w.Namespace,
		}
	}
	mergeSecretMaps(escapedData, rawData, secretData)
	return escapedData, rawData, nil
}

func (w *Webhook) prepareTemplatePushData(ctx context.Context, ref esv1.PushSecretData, secrets []Secret) (escapedData, rawData map[string]map[string]string, err error) {
	secretData := make(map[string]map[string]string, len(secrets))
	if err := w.getTemplatedSecrets(ctx, secrets, secretData); err != nil {
		return nil, nil, err
	}

	escapedData = make(map[string]map[string]string, len(secretData)+1)
	rawData = make(map[string]map[string]string, len(secretData)+1)
	if ref != nil {
		escapedRef := map[string]string{
			"remoteKey": url.QueryEscape(ref.GetRemoteKey()),
		}
		rawRef := map[string]string{
			"remoteKey": ref.GetRemoteKey(),
		}
		if v := ref.GetSecretKey(); v != "" {
			escapedRef["secretKey"] = url.QueryEscape(v)
			rawRef["secretKey"] = v
		}
		escapedData["remoteRef"] = escapedRef
		rawData["remoteRef"] = rawRef
	}
	mergeSecretMaps(escapedData, rawData, secretData)
	return escapedData, rawData, nil
}

func mergeSecretMaps(escapedData, rawData, secretData map[string]map[string]string) {
	for name, kv := range secretData {
		if name == "remoteRef" {
			if escapedData["remoteRef"] == nil {
				escapedData["remoteRef"] = maps.Clone(kv)
			} else {
				maps.Copy(escapedData["remoteRef"], kv)
			}
			if rawData["remoteRef"] == nil {
				rawData["remoteRef"] = maps.Clone(kv)
			} else {
				maps.Copy(rawData["remoteRef"], kv)
			}
			continue
		}
		escapedData[name] = kv
		rawData[name] = kv
	}
}

// GetTemplateData prepares the template data for webhook requests based on the given remote reference.
func (w *Webhook) GetTemplateData(ctx context.Context, ref *esv1.ExternalSecretDataRemoteRef, secrets []Secret, urlEncode bool) (map[string]map[string]string, error) {
	data := map[string]map[string]string{}
	if ref != nil {
		if urlEncode {
			data["remoteRef"] = map[string]string{
				"key":       url.QueryEscape(ref.Key),
				"version":   url.QueryEscape(ref.Version),
				"property":  url.QueryEscape(ref.Property),
				"namespace": w.Namespace,
			}
		} else {
			data["remoteRef"] = map[string]string{
				"key":       ref.Key,
				"version":   ref.Version,
				"property":  ref.Property,
				"namespace": w.Namespace,
			}
		}
	}

	if err := w.getTemplatedSecrets(ctx, secrets, data); err != nil {
		return nil, err
	}
	return data, nil
}

// GetTemplatePushData prepares the template data for webhook push requests.
func (w *Webhook) GetTemplatePushData(ctx context.Context, ref esv1.PushSecretData, secrets []Secret, urlEncode bool) (map[string]map[string]string, error) {
	data := map[string]map[string]string{}
	if ref != nil {
		if urlEncode {
			data["remoteRef"] = map[string]string{
				"remoteKey": url.QueryEscape(ref.GetRemoteKey()),
			}
			if v := ref.GetSecretKey(); v != "" {
				data["remoteRef"]["secretKey"] = url.QueryEscape(v)
			}
		} else {
			data["remoteRef"] = map[string]string{
				"remoteKey": ref.GetRemoteKey(),
			}
			if v := ref.GetSecretKey(); v != "" {
				data["remoteRef"]["secretKey"] = v
			}
		}
	}

	if err := w.getTemplatedSecrets(ctx, secrets, data); err != nil {
		return nil, err
	}

	return data, nil
}

func (w *Webhook) getTemplatedSecrets(ctx context.Context, secrets []Secret, data map[string]map[string]string) error {
	for _, secref := range secrets {
		if _, ok := data[secref.Name]; !ok {
			data[secref.Name] = make(map[string]string)
		}
		secret, err := w.getStoreSecret(ctx, secref.SecretRef)
		if err != nil {
			return err
		}
		for sKey, sVal := range secret.Data {
			data[secref.Name][sKey] = string(sVal)
		}
	}

	return nil
}

// GetWebhookData makes a request to the webhook endpoint and returns the raw response data.
func (w *Webhook) GetWebhookData(ctx context.Context, provider *Spec, ref *esv1.ExternalSecretDataRemoteRef) ([]byte, error) {
	if w.HTTP == nil {
		return nil, errors.New("http client not initialized")
	}

	// Parse store secrets once for both URL-escaped and raw template execution
	escapedData, rawData, err := w.PrepareTemplateData(ctx, ref, provider.Secrets)
	if err != nil {
		return nil, err
	}

	return w.GetWebhookDataWithTemplateData(ctx, provider, escapedData, rawData)
}

// GetWebhookDataWithTemplateData makes a request to the webhook endpoint using
// precomputed URL-escaped and raw template data maps.
func (w *Webhook) GetWebhookDataWithTemplateData(ctx context.Context, provider *Spec, escapedData, rawData map[string]map[string]string) ([]byte, error) {
	if w.HTTP == nil {
		return nil, errors.New("http client not initialized")
	}

	// set method
	method := provider.Method
	if method == "" {
		method = http.MethodGet
	}

	// set url
	url, err := ExecuteTemplateString(provider.URL, escapedData)
	if err != nil {
		return nil, fmt.Errorf("failed to parse url: %w", err)
	}

	// set body
	body, err := ExecuteTemplate(provider.Body, rawData)
	if err != nil {
		return nil, fmt.Errorf("failed to parse body: %w", err)
	}

	return w.executeRequest(ctx, provider, body.Bytes(), url, method, rawData)
}

// PushWebhookData pushes data to a webhook endpoint.
func (w *Webhook) PushWebhookData(ctx context.Context, provider *Spec, data []byte, remoteKey esv1.PushSecretData) error {
	if w.HTTP == nil {
		return errors.New("http client not initialized")
	}

	method := provider.Method
	if method == "" {
		method = http.MethodPost
	}

	escapedData, rawData, err := w.prepareTemplatePushData(ctx, remoteKey, provider.Secrets)
	if err != nil {
		return err
	}
	escapedData["remoteRef"][remoteKey.GetRemoteKey()] = url.QueryEscape(string(data))
	rawData["remoteRef"][remoteKey.GetRemoteKey()] = string(data)

	url, err := ExecuteTemplateString(provider.URL, escapedData)
	if err != nil {
		return fmt.Errorf("failed to parse url: %w", err)
	}

	// By default, set the Secret's bytes as body.
	body := data
	// provider.Body is the body template written in the Store.
	// As Stores are admin written, the admin has to care about
	// what's in the body to avoid exfiltration.
	if provider.Body != "" {
		rendered, err := ExecuteTemplate(provider.Body, rawData)
		if err != nil {
			return fmt.Errorf("failed to parse body: %w", err)
		}
		body = rendered.Bytes()
	}

	if _, err := w.executeRequest(ctx, provider, body, url, method, rawData); err != nil {
		return fmt.Errorf("failed to push webhook data: %w", err)
	}

	return nil
}

func (w *Webhook) executeRequest(ctx context.Context, provider *Spec, data []byte, reqURL, method string, rawData map[string]map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, reqURL, bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	if provider.Headers != nil {
		req, err = w.ReqAddHeaders(req, provider, rawData)
		if err != nil {
			return nil, err
		}
	}

	if provider.Auth != nil {
		req, err = w.ReqAddAuth(ctx, req, provider)
		if err != nil {
			return nil, err
		}
	}

	if w.EnableCoalescing && method == http.MethodGet {
		if freshness, tracker, ok := esutils.RequestFreshnessFromContext(ctx); ok {
			coalescer := w.coalescer
			if coalescer == nil {
				coalescer = defaultWebhookCoalescer
			}
			key := coalescer.computeKey(method, reqURL, req.Header, data, w, provider)
			if freshness.MaxAge > 0 {
				body, startedAt, err := coalescer.do(ctx, key, freshness, func() ([]byte, error) {
					return w.doCoalescedHTTPRequest(ctx, req, data, provider)
				})
				if err != nil {
					return nil, err
				}
				tracker.Record(startedAt)
				return body, nil
			}
			startedAt, myEpoch := coalescer.beginLive(key)
			body, err := w.doHTTPRequest(req)
			coalescer.finishLive(key, startedAt, myEpoch, body, err)
			if err != nil {
				return nil, err
			}
			tracker.Record(startedAt)
			return body, nil
		}
	}

	return w.doHTTPRequest(req)
}

func (w *Webhook) doCoalescedHTTPRequest(callerCtx context.Context, req *http.Request, data []byte, provider *Spec) ([]byte, error) {
	reqCtx := context.WithoutCancel(callerCtx)
	if provider != nil && provider.Timeout != nil && provider.Timeout.Duration > 0 {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(reqCtx, provider.Timeout.Duration)
		defer cancel()
	}

	detachedReq := req.Clone(reqCtx)
	if len(data) == 0 {
		detachedReq.Body = http.NoBody
		detachedReq.ContentLength = 0
		detachedReq.GetBody = nil
	} else {
		detachedReq.Body = io.NopCloser(bytes.NewReader(data))
		detachedReq.ContentLength = int64(len(data))
		detachedReq.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(data)), nil
		}
	}
	return w.doHTTPRequest(detachedReq)
}

func (w *Webhook) doHTTPRequest(req *http.Request) ([]byte, error) {
	resp, err := w.HTTP.Do(req)
	metrics.ObserveAPICall(ProviderWebhook, CallWebhookHTTPReq, err)
	if err != nil {
		return nil, fmt.Errorf("failed to call endpoint: %w", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	if resp.StatusCode == 404 {
		return nil, esv1.NoSecretError{}
	}

	if resp.StatusCode == http.StatusNotModified {
		return nil, esv1.NotModifiedError{}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("endpoint gave error %s", resp.Status)
	}

	// return response body
	responseBodySize := maxResponseBodySize.Load()
	body, err := io.ReadAll(io.LimitReader(resp.Body, responseBodySize+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}
	if int64(len(body)) > responseBodySize {
		return nil, fmt.Errorf("response body exceeds %d bytes", responseBodySize)
	}
	return body, nil
}

// ReqAddHeaders adds headers to an HTTP request based on provider configuration.
func (w *Webhook) ReqAddHeaders(r *http.Request, provider *Spec, rawData map[string]map[string]string) (*http.Request, error) {
	reqWithHeaders := r

	for hKey, hValueTpl := range provider.Headers {
		hValue, err := ExecuteTemplateString(hValueTpl, rawData)
		if err != nil {
			return nil, fmt.Errorf("failed to parse header %s: %w", hKey, err)
		}
		reqWithHeaders.Header.Add(hKey, hValue)
	}

	return reqWithHeaders, nil
}

// ReqAddAuth adds authentication to an HTTP request based on provider configuration.
func (w *Webhook) ReqAddAuth(ctx context.Context, r *http.Request, provider *Spec) (*http.Request, error) {
	reqWithAuth := r

	//nolint:gocritic // singleCaseSwitch: we prefer to keep it as a switch for clarity
	switch {
	case provider.Auth.NTLM != nil:
		userSecretRef := provider.Auth.NTLM.UserName
		userSecret, err := w.getStoreSecret(ctx, userSecretRef)
		if err != nil {
			return nil, err
		}
		username := string(userSecret.Data[userSecretRef.Key])

		PasswordSecretRef := provider.Auth.NTLM.Password
		PasswordSecret, err := w.getStoreSecret(ctx, PasswordSecretRef)
		if err != nil {
			return nil, err
		}
		password := string(PasswordSecret.Data[PasswordSecretRef.Key])

		// This overwrites auth headers set by providers.headers
		reqWithAuth.SetBasicAuth(username, password)
	}
	return reqWithAuth, nil
}

// GetHTTPClient returns an HTTP client configured according to the provider specification.
func (w *Webhook) GetHTTPClient(ctx context.Context, provider *Spec) (*http.Client, error) {
	c := &http.Client{}

	// add timeout to client if it is there
	if provider.Timeout != nil {
		c.Timeout = provider.Timeout.Duration
	}

	hasCA := len(provider.CABundle) > 0 || provider.CAProvider != nil
	hasNTLM := provider.Auth != nil && provider.Auth.NTLM != nil

	switch {
	case hasNTLM:
		// NTLM authenticates connections per credential, so keep a dedicated transport per client.
		transport, err := esutils.CloneDefaultHTTPTransport()
		if err != nil {
			return nil, err
		}
		if hasCA {
			ca, err := w.fetchCACert(ctx, provider)
			if err != nil {
				return nil, err
			}
			w.caHash = sha256.Sum256(ca)
			w.hasCAHash = true
			caCertPool := x509.NewCertPool()
			if !caCertPool.AppendCertsFromPEM(ca) {
				return nil, errors.New("failed to append cabundle")
			}
			transport.TLSClientConfig = &tls.Config{
				RootCAs:       caCertPool,
				Renegotiation: tls.RenegotiateOnceAsClient,
			}
		}
		transport.TLSNextProto = map[string]func(authority string, c *tls.Conn) http.RoundTripper{} // Needed to disable HTTP/2
		c.Transport = &ntlmssp.Negotiator{RoundTripper: transport}
	case hasCA:
		ca, err := w.fetchCACert(ctx, provider)
		if err != nil {
			return nil, err
		}
		w.caHash = sha256.Sum256(ca)
		w.hasCAHash = true
		transport, err := caTransportCache.getOrCreate(ca)
		if err != nil {
			return nil, err
		}
		c.Transport = transport
	default:
		w.hasCAHash = false
		transport, err := getSharedDefaultTransport()
		if err != nil {
			return nil, err
		}
		c.Transport = transport
	}

	// return client with all add-ons
	return c, nil
}

// Close releases per-client HTTP resources (such as dedicated NTLM transports)
// without closing shared pooled transports.
func (w *Webhook) Close() {
	if w.HTTP == nil {
		return
	}
	if neg, ok := w.HTTP.Transport.(*ntlmssp.Negotiator); ok {
		if tr, ok := neg.RoundTripper.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
}

func (w *Webhook) fetchCACert(ctx context.Context, provider *Spec) ([]byte, error) {
	return esutils.FetchCACertFromSource(ctx, esutils.CreateCertOpts{
		CABundle:   provider.CABundle,
		CAProvider: provider.CAProvider,
		StoreKind:  w.StoreKind,
		Namespace:  w.Namespace,
		Client:     w.Kube,
	})
}

// GetCACertPool returns a certificate pool for TLS connections based on provider configuration.
func (w *Webhook) GetCACertPool(ctx context.Context, provider *Spec) (*x509.CertPool, error) {
	caCertPool := x509.NewCertPool()
	ca, err := w.fetchCACert(ctx, provider)
	if err != nil {
		return nil, err
	}
	ok := caCertPool.AppendCertsFromPEM(ca)
	if !ok {
		return nil, errors.New("failed to append cabundle")
	}

	return caCertPool, nil
}

// ExecuteTemplateString executes a template and returns the result as a string.
func ExecuteTemplateString(tmpl string, data map[string]map[string]string) (string, error) {
	result, err := ExecuteTemplate(tmpl, data)
	if err != nil {
		return "", err
	}
	return result.String(), nil
}

// ExecuteTemplate executes a template and returns the result as a bytes.Buffer.
// Rendering goes through the shared bounded executor so a tenant-supplied
// template cannot grow the output without limit.
func ExecuteTemplate(tmpl string, data map[string]map[string]string) (bytes.Buffer, error) {
	var result bytes.Buffer
	if tmpl == "" {
		return result, nil
	}
	if !strings.Contains(tmpl, "{{") {
		out, err := template.ExecuteLiteral(tmpl)
		if err != nil {
			return result, err
		}
		result.Write(out)
		return result, nil
	}
	urlt, err := webhookTemplateCache.getOrParse(tmpl)
	if err != nil {
		return result, err
	}
	out, err := template.ExecuteTemplate(urlt, data)
	if err != nil {
		return result, err
	}
	result.Write(out)
	return result, nil
}
