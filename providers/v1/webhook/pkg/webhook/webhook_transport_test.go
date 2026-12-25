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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	ntlmssp "github.com/Azure/go-ntlmssp"
)

func newTestServerWithUniqueCA(t *testing.T, commonName string) (*httptest.Server, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	tlsCert, err := tls.X509KeyPair(caPEM, keyPEM)
	if err != nil {
		t.Fatalf("load key pair: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return srv, caPEM
}

func TestGetHTTPClientTransportSharingAndIsolation(t *testing.T) {
	wh := &Webhook{}

	// 1. Default clients share one pooled transport with tuned idle limits.
	c1, err := wh.GetHTTPClient(context.Background(), &Spec{})
	if err != nil {
		t.Fatalf("GetHTTPClient default 1 error = %v", err)
	}
	c2, err := wh.GetHTTPClient(context.Background(), &Spec{})
	if err != nil {
		t.Fatalf("GetHTTPClient default 2 error = %v", err)
	}
	t1, ok := c1.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("default transport type = %T, want *http.Transport", c1.Transport)
	}
	t2, ok := c2.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("default transport type = %T, want *http.Transport", c2.Transport)
	}
	if t1 != t2 {
		t.Fatal("default HTTP clients did not share the same pooled transport")
	}
	if t1.MaxIdleConns != sharedTransportMaxIdleConns || t1.MaxIdleConnsPerHost != sharedTransportMaxIdleConnsPerHost {
		t.Fatalf("unexpected pool settings: MaxIdleConns=%d MaxIdleConnsPerHost=%d", t1.MaxIdleConns, t1.MaxIdleConnsPerHost)
	}

	// 2. CA-only clients with identical CA PEM share one transport; different CA PEMs get distinct transports.
	srvA, pemA := newTestServerWithUniqueCA(t, "ca-a")
	srvB, pemB := newTestServerWithUniqueCA(t, "ca-b")

	ca1, err := wh.GetHTTPClient(context.Background(), &Spec{CABundle: pemA})
	if err != nil {
		t.Fatalf("GetHTTPClient CA A1 error = %v", err)
	}
	ca2, err := wh.GetHTTPClient(context.Background(), &Spec{CABundle: pemA})
	if err != nil {
		t.Fatalf("GetHTTPClient CA A2 error = %v", err)
	}
	caB, err := wh.GetHTTPClient(context.Background(), &Spec{CABundle: pemB})
	if err != nil {
		t.Fatalf("GetHTTPClient CA B error = %v", err)
	}
	if ca1.Transport != ca2.Transport {
		t.Fatal("CA-only clients with identical CA bundle did not share transport")
	}
	if ca1.Transport == caB.Transport {
		t.Fatal("CA-only clients with different CA bundles unexpectedly shared transport")
	}
	if resp, err := ca1.Get(srvA.URL); err != nil {
		t.Fatalf("CA A request failed: %v", err)
	} else {
		_ = resp.Body.Close()
	}
	if resp, err := caB.Get(srvB.URL); err != nil {
		t.Fatalf("CA B request failed: %v", err)
	} else {
		_ = resp.Body.Close()
	}

	// 3. NTLM clients never share transports across clients.
	ntlmSpec := &Spec{Auth: &AuthorizationProtocol{NTLM: &NTLMProtocol{}}}
	n1, err := wh.GetHTTPClient(context.Background(), ntlmSpec)
	if err != nil {
		t.Fatalf("GetHTTPClient NTLM 1 error = %v", err)
	}
	n2, err := wh.GetHTTPClient(context.Background(), ntlmSpec)
	if err != nil {
		t.Fatalf("GetHTTPClient NTLM 2 error = %v", err)
	}
	neg1, ok := n1.Transport.(*ntlmssp.Negotiator)
	if !ok {
		t.Fatalf("NTLM transport 1 type = %T", n1.Transport)
	}
	neg2, ok := n2.Transport.(*ntlmssp.Negotiator)
	if !ok {
		t.Fatalf("NTLM transport 2 type = %T", n2.Transport)
	}
	if neg1 == neg2 || neg1.RoundTripper == neg2.RoundTripper {
		t.Fatal("NTLM clients must not share transports")
	}

	// Close on NTLM Webhook should not panic and should not affect shared default transport.
	whNTLM := &Webhook{HTTP: n1}
	whNTLM.Close()
}

func TestGetHTTPClientDefaultTransportSupportsHTTP2(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Proto", r.Proto)
		w.WriteHeader(http.StatusOK)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)

	wh := &Webhook{}
	c, err := wh.GetHTTPClient(context.Background(), &Spec{})
	if err != nil {
		t.Fatalf("GetHTTPClient error = %v", err)
	}
	baseTr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", c.Transport)
	}
	if !baseTr.ForceAttemptHTTP2 {
		t.Fatal("expected ForceAttemptHTTP2 = true on shared default transport")
	}

	// Verify cloning the shared transport with the test server's CA negotiates HTTP/2.0 cleanly.
	tr := baseTr.Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
	resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
	if err != nil {
		t.Fatalf("HTTP/2 TLS request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.Proto != "HTTP/2.0" {
		t.Fatalf("expected HTTP/2.0, got %s", resp.Proto)
	}
}

func TestCATransportLRUEvictionAndConcurrency(t *testing.T) {
	_, pemA := newTestServerWithUniqueCA(t, "lru-a")
	_, pemB := newTestServerWithUniqueCA(t, "lru-b")
	_, pemC := newTestServerWithUniqueCA(t, "lru-c")

	lru := newCATransportLRU(2)
	trA, err := lru.getOrCreate(pemA)
	if err != nil {
		t.Fatal(err)
	}
	trB, err := lru.getOrCreate(pemB)
	if err != nil {
		t.Fatal(err)
	}
	// Touch A so B becomes LRU.
	trA2, err := lru.getOrCreate(pemA)
	if err != nil {
		t.Fatal(err)
	}
	if trA != trA2 {
		t.Fatal("expected hit for pemA")
	}
	// Insert C -> evicts B.
	if _, err := lru.getOrCreate(pemC); err != nil {
		t.Fatal(err)
	}
	// A still cached.
	trA3, err := lru.getOrCreate(pemA)
	if err != nil {
		t.Fatal(err)
	}
	if trA != trA3 {
		t.Fatal("expected pemA to stay in LRU")
	}
	// B was evicted -> new transport instance.
	trB2, err := lru.getOrCreate(pemB)
	if err != nil {
		t.Fatal(err)
	}
	if trB == trB2 {
		t.Fatal("expected pemB to have been evicted")
	}

	// Concurrent getOrCreate under -race.
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				if _, err := lru.getOrCreate(pemA); err != nil {
					t.Errorf("concurrent getOrCreate(pemA) error = %v", err)
				}
				if _, err := lru.getOrCreate(pemC); err != nil {
					t.Errorf("concurrent getOrCreate(pemC) error = %v", err)
				}
			}
		}()
	}
	wg.Wait()
}
