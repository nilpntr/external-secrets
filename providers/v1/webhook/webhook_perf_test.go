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
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"
	"github.com/external-secrets/external-secrets/providers/v1/webhook/pkg/webhook"
)

type countingSecretClient struct {
	client.Client
	secretGets atomic.Int64
}

func (c *countingSecretClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*corev1.Secret); ok {
		c.secretGets.Add(1)
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func TestGetProviderDirectConversionParityWithJSON(t *testing.T) {
	// Guard against adding a field to esv1.WebhookProvider or webhook.Spec without updating convertProvider.
	if got, want := reflect.TypeFor[esv1.WebhookProvider]().NumField(), reflect.TypeFor[webhook.Spec]().NumField(); got != want {
		t.Fatalf("field count mismatch: esv1.WebhookProvider has %d fields, webhook.Spec has %d", got, want)
	}

	userNS := "auth-ns"
	passNS := "pass-ns"
	secNS := "sec-ns"
	caNS := "ca-ns"
	wp := &esv1.WebhookProvider{
		Method: http.MethodPost,
		URL:    "https://example.com/secrets/{{ .remoteRef.key }}",
		Headers: map[string]string{
			"Authorization": "Bearer {{ .creds.token }}",
			"X-Custom":      "value",
		},
		Auth: &esv1.AuthorizationProtocol{
			NTLM: &esv1.NTLMProtocol{
				UserName: esmeta.SecretKeySelector{
					Name:      "ntlm-user",
					Namespace: &userNS,
					Key:       "username",
				},
				Password: esmeta.SecretKeySelector{
					Name:      "ntlm-pass",
					Namespace: &passNS,
					Key:       "password",
				},
			},
		},
		Body:    `{"key":"{{ .remoteRef.key }}"}`,
		Timeout: &metav1.Duration{Duration: 7 * time.Second},
		Result: esv1.WebhookResult{
			JSONPath: "$.data.{{ .remoteRef.property }}",
		},
		Secrets: []esv1.WebhookSecret{
			{
				Name: "creds",
				SecretRef: esmeta.SecretKeySelector{
					Name:      "webhook-creds",
					Namespace: &secNS,
					Key:       "token",
				},
			},
		},
		CABundle: []byte("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"),
		CAProvider: &esv1.WebhookCAProvider{
			Type:      esv1.WebhookCAProviderTypeSecret,
			Name:      "ca-secret",
			Key:       "ca.crt",
			Namespace: &caNS,
		},
	}

	store := &esv1.ClusterSecretStore{
		Spec: esv1.SecretStoreSpec{
			Provider: &esv1.SecretStoreProvider{
				Webhook: wp,
			},
		},
	}

	got, err := getProvider(store)
	if err != nil {
		t.Fatalf("getProvider() error = %v", err)
	}

	raw, err := json.Marshal(wp)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	var want webhook.Spec
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}

	if !reflect.DeepEqual(got, &want) {
		t.Fatalf("convertProvider mismatch:\n got: %#v\nwant: %#v", got, &want)
	}

	// Verify converted struct does not alias mutable fields from the store spec.
	got.Headers["X-Custom"] = "mutated"
	got.CABundle[0] = 'X'
	got.Timeout.Duration = time.Minute
	*got.CAProvider.Namespace = "mutated-ns"
	*got.Secrets[0].SecretRef.Namespace = "mutated-sec-ns"
	*got.Auth.NTLM.UserName.Namespace = "mutated-auth-ns"

	if wp.Headers["X-Custom"] != "value" ||
		wp.CABundle[0] == 'X' ||
		wp.Timeout.Duration != 7*time.Second ||
		*wp.CAProvider.Namespace != "ca-ns" ||
		*wp.Secrets[0].SecretRef.Namespace != "sec-ns" ||
		*wp.Auth.NTLM.UserName.Namespace != "auth-ns" {
		t.Fatal("mutating converted webhook.Spec unexpectedly mutated source esv1.WebhookProvider")
	}
}

func TestGetSecretAndGetSecretMapSingleSecretReadAndEmptyJSONPath(t *testing.T) {
	secNS := "default"
	kube := &countingSecretClient{
		Client: fake.NewClientBuilder().WithObjects(&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: secNS,
				Name:      "webhook-auth",
				Labels:    map[string]string{"external-secrets.io/type": "webhook"},
			},
			Data: map[string][]byte{"token": []byte("s3cr3t")},
		}).Build(),
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Token") != "s3cr3t" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/plain" {
			_, _ = w.Write([]byte("raw-non-json-value"))
			return
		}
		_, _ = w.Write([]byte(`{"first":{"a":"1"},"second":{"b":"2"}}`))
	}))
	defer ts.Close()

	makeStore := func(path, jsonPath string) *esv1.ClusterSecretStore {
		return &esv1.ClusterSecretStore{
			TypeMeta: metav1.TypeMeta{Kind: esv1.ClusterSecretStoreKind},
			ObjectMeta: metav1.ObjectMeta{
				Name: "wh-store",
			},
			Spec: esv1.SecretStoreSpec{
				Provider: &esv1.SecretStoreProvider{
					Webhook: &esv1.WebhookProvider{
						URL: ts.URL + path,
						Headers: map[string]string{
							"X-Token": "{{ .auth.token }}",
						},
						Result: esv1.WebhookResult{
							JSONPath: jsonPath,
						},
						Secrets: []esv1.WebhookSecret{
							{
								Name: "auth",
								SecretRef: esmeta.SecretKeySelector{
									Name:      "webhook-auth",
									Namespace: &secNS,
								},
							},
						},
					},
				},
			},
		}
	}

	prov := &Provider{}

	t.Run("GetSecret empty JSONPath reads store secret once", func(t *testing.T) {
		kube.secretGets.Store(0)
		c, err := prov.NewClient(context.Background(), makeStore("/plain", ""), kube, "default")
		if err != nil {
			t.Fatalf("NewClient() error = %v", err)
		}
		got, err := c.GetSecret(context.Background(), esv1.ExternalSecretDataRemoteRef{Key: "k"})
		if err != nil {
			t.Fatalf("GetSecret() error = %v", err)
		}
		if string(got) != "raw-non-json-value" {
			t.Fatalf("GetSecret() = %q, want raw-non-json-value", got)
		}
		if gets := kube.secretGets.Load(); gets != 1 {
			t.Fatalf("Secret GETs = %d, want 1", gets)
		}
	})

	t.Run("GetSecret templated JSONPath reads store secret once", func(t *testing.T) {
		kube.secretGets.Store(0)
		c, err := prov.NewClient(context.Background(), makeStore("/json", "$.{{ .remoteRef.property }}.a"), kube, "default")
		if err != nil {
			t.Fatalf("NewClient() error = %v", err)
		}
		got, err := c.GetSecret(context.Background(), esv1.ExternalSecretDataRemoteRef{Key: "k", Property: "first"})
		if err != nil {
			t.Fatalf("GetSecret() error = %v", err)
		}
		if string(got) != "1" {
			t.Fatalf("GetSecret() = %q, want 1", got)
		}
		if gets := kube.secretGets.Load(); gets != 1 {
			t.Fatalf("Secret GETs = %d, want 1", gets)
		}
	})

	t.Run("GetSecretMap empty JSONPath reads store secret once", func(t *testing.T) {
		kube.secretGets.Store(0)
		c, err := prov.NewClient(context.Background(), makeStore("/json", ""), kube, "default")
		if err != nil {
			t.Fatalf("NewClient() error = %v", err)
		}
		got, err := c.GetSecretMap(context.Background(), esv1.ExternalSecretDataRemoteRef{Key: "k"})
		if err != nil {
			t.Fatalf("GetSecretMap() error = %v", err)
		}
		if len(got) != 2 {
			t.Fatalf("GetSecretMap() len = %d, want 2", len(got))
		}
		if gets := kube.secretGets.Load(); gets != 1 {
			t.Fatalf("Secret GETs = %d, want 1", gets)
		}
	})

	t.Run("GetSecretMap templated JSONPath reads once and does not mutate cached spec", func(t *testing.T) {
		kube.secretGets.Store(0)
		c, err := prov.NewClient(context.Background(), makeStore("/json", "$.{{ .remoteRef.property }}"), kube, "default")
		if err != nil {
			t.Fatalf("NewClient() error = %v", err)
		}
		got1, err := c.GetSecretMap(context.Background(), esv1.ExternalSecretDataRemoteRef{Key: "k", Property: "first"})
		if err != nil {
			t.Fatalf("first GetSecretMap() error = %v", err)
		}
		if string(got1["a"]) != "1" {
			t.Fatalf("first GetSecretMap() = %v, want a=1", got1)
		}
		if gets := kube.secretGets.Load(); gets != 1 {
			t.Fatalf("Secret GETs after first call = %d, want 1", gets)
		}

		// Second call with different property must still render the original template
		// while reusing the per-reconcile memoized auth Secret.
		got2, err := c.GetSecretMap(context.Background(), esv1.ExternalSecretDataRemoteRef{Key: "k", Property: "second"})
		if err != nil {
			t.Fatalf("second GetSecretMap() error = %v", err)
		}
		if string(got2["b"]) != "2" {
			t.Fatalf("second GetSecretMap() = %v, want b=2", got2)
		}
		if gets := kube.secretGets.Load(); gets != 1 {
			t.Fatalf("Secret GETs after second call on same client = %d, want 1", gets)
		}

		// A fresh per-reconcile client must fetch the auth Secret again.
		cFresh, err := prov.NewClient(context.Background(), makeStore("/json", "$.{{ .remoteRef.property }}"), kube, "default")
		if err != nil {
			t.Fatalf("fresh NewClient() error = %v", err)
		}
		if _, err := cFresh.GetSecretMap(context.Background(), esv1.ExternalSecretDataRemoteRef{Key: "k", Property: "first"}); err != nil {
			t.Fatalf("fresh GetSecretMap() error = %v", err)
		}
		if gets := kube.secretGets.Load(); gets != 2 {
			t.Fatalf("Secret GETs after fresh client = %d, want 2", gets)
		}
	})

	t.Run("Concurrent GetSecret calls on one client fetch auth secret once", func(t *testing.T) {
		kube.secretGets.Store(0)
		c, err := prov.NewClient(context.Background(), makeStore("/json", "$.{{ .remoteRef.property }}.a"), kube, "default")
		if err != nil {
			t.Fatalf("NewClient() error = %v", err)
		}
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				got, err := c.GetSecret(context.Background(), esv1.ExternalSecretDataRemoteRef{Key: "k", Property: "first"})
				if err != nil {
					errs <- err
					return
				}
				if string(got) != "1" {
					errs <- err
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("concurrent GetSecret() error = %v", err)
			}
		}
		if gets := kube.secretGets.Load(); gets != 1 {
			t.Fatalf("Secret GETs across 8 concurrent GetSecret calls = %d, want 1", gets)
		}
	})

	t.Run("Direct struct WebHook without NewClient falls back to getProvider", func(t *testing.T) {
		store := makeStore("/plain", "")
		whClient := &WebHook{
			store: store,
			wh: webhook.Webhook{
				Kube:          kube,
				Namespace:     "default",
				StoreKind:     esv1.ClusterSecretStoreKind,
				HTTP:          ts.Client(),
				EnforceLabels: true,
				ClusterScoped: true,
			},
		}
		got, err := whClient.GetSecret(context.Background(), esv1.ExternalSecretDataRemoteRef{Key: "k"})
		if err != nil {
			t.Fatalf("GetSecret() error = %v", err)
		}
		if string(got) != "raw-non-json-value" {
			t.Fatalf("GetSecret() = %q, want raw-non-json-value", got)
		}
	})
}

func TestWebhookSharedHTTPTransportReusesConnections(t *testing.T) {
	var remoteAddrs []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remoteAddrs = append(remoteAddrs, r.RemoteAddr)
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	store := &esv1.ClusterSecretStore{
		TypeMeta: metav1.TypeMeta{Kind: esv1.ClusterSecretStoreKind},
		Spec: esv1.SecretStoreSpec{
			Provider: &esv1.SecretStoreProvider{
				Webhook: &esv1.WebhookProvider{
					URL: ts.URL,
				},
			},
		},
	}

	prov := &Provider{}
	c1, err := prov.NewClient(context.Background(), store, nil, "default")
	if err != nil {
		t.Fatalf("NewClient 1 error = %v", err)
	}
	c2, err := prov.NewClient(context.Background(), store, nil, "default")
	if err != nil {
		t.Fatalf("NewClient 2 error = %v", err)
	}

	if _, err := c1.GetSecret(context.Background(), esv1.ExternalSecretDataRemoteRef{Key: "k1"}); err != nil {
		t.Fatalf("c1 GetSecret error = %v", err)
	}
	if err := c1.Close(context.Background()); err != nil {
		t.Fatalf("c1 Close error = %v", err)
	}
	if _, err := c2.GetSecret(context.Background(), esv1.ExternalSecretDataRemoteRef{Key: "k2"}); err != nil {
		t.Fatalf("c2 GetSecret error = %v", err)
	}
	if err := c2.Close(context.Background()); err != nil {
		t.Fatalf("c2 Close error = %v", err)
	}

	if len(remoteAddrs) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(remoteAddrs))
	}
	if remoteAddrs[0] != remoteAddrs[1] {
		t.Fatalf("expected shared transport to reuse TCP connection across clients: addr1=%s addr2=%s", remoteAddrs[0], remoteAddrs[1])
	}
}

func TestWebHookSupportsConcurrentReadsDisabledForNTLM(t *testing.T) {
	plain := &WebHook{provider: &webhook.Spec{URL: "https://example.com"}}
	if !plain.SupportsConcurrentReads() {
		t.Fatal("expected plain webhook to support concurrent reads")
	}
	ntlm := &WebHook{provider: &webhook.Spec{
		URL:  "https://example.com",
		Auth: &webhook.AuthorizationProtocol{NTLM: &webhook.NTLMProtocol{}},
	}}
	if ntlm.SupportsConcurrentReads() {
		t.Fatal("expected NTLM webhook to disable concurrent reads")
	}
}
