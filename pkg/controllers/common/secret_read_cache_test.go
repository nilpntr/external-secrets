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

package ctrlcommon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

type fakeSecretBackend struct {
	client.Client

	mu      sync.Mutex
	secrets map[client.ObjectKey]*corev1.Secret
	getErr  error

	secretGets atomic.Int64
	otherGets  atomic.Int64
	metaGets   atomic.Int64
	metaErr    error
}

func newFakeSecretBackend(t *testing.T, objs ...client.Object) *fakeSecretBackend {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("add corev1 to scheme: %v", err)
	}
	base := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	b := &fakeSecretBackend{
		Client:  base,
		secrets: make(map[client.ObjectKey]*corev1.Secret),
	}
	for _, o := range objs {
		if sec, ok := o.(*corev1.Secret); ok {
			b.secrets[client.ObjectKeyFromObject(sec)] = sec.DeepCopy()
		}
	}
	return b
}

func (b *fakeSecretBackend) setSecret(sec *corev1.Secret) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.secrets[client.ObjectKeyFromObject(sec)] = sec.DeepCopy()
}

func (b *fakeSecretBackend) deleteSecret(key client.ObjectKey) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.secrets, key)
}

func (b *fakeSecretBackend) setGetErr(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.getErr = err
}

func (b *fakeSecretBackend) setMetaErr(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.metaErr = err
}

func (b *fakeSecretBackend) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	switch target := obj.(type) {
	case *metav1.PartialObjectMetadata:
		b.metaGets.Add(1)
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.metaErr != nil {
			return b.metaErr
		}
		sec, ok := b.secrets[key]
		if !ok {
			return apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, key.Name)
		}
		target.ObjectMeta = *sec.ObjectMeta.DeepCopy()
		return nil
	case *corev1.Secret:
		b.secretGets.Add(1)
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.getErr != nil {
			return b.getErr
		}
		sec, ok := b.secrets[key]
		if !ok {
			return apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, key.Name)
		}
		sec.DeepCopyInto(target)
		return nil
	default:
		b.otherGets.Add(1)
		return b.Client.Get(ctx, key, obj, opts...)
	}
}

type metadataOnlyReader struct {
	backend *fakeSecretBackend
}

func (r *metadataOnlyReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*metav1.PartialObjectMetadata); !ok {
		return fmt.Errorf("unexpected non-metadata Get type %T on metadataReader", obj)
	}
	return r.backend.Get(ctx, key, obj, opts...)
}

func (r *metadataOnlyReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	return r.backend.List(ctx, list, opts...)
}

func makeTestSecret(ns, name string, uid types.UID, rv string, data map[string][]byte) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       ns,
			Name:            name,
			UID:             uid,
			ResourceVersion: rv,
			Labels:          map[string]string{"app": "test"},
			Annotations:     map[string]string{"note": "v1"},
		},
		Data: data,
	}
}

func TestSecretReadCacheHitAndSeparateMetadataReader(t *testing.T) {
	sec := makeTestSecret("ns1", "auth", "uid-1", "10", map[string][]byte{"token": []byte("abc")})
	backend := newFakeSecretBackend(t, sec)
	cached := NewSecretReadCacheClientWithMetadataReader(backend, &metadataOnlyReader{backend: backend}, 16)

	key := client.ObjectKey{Namespace: "ns1", Name: "auth"}
	for i := range 5 {
		got := &corev1.Secret{}
		if err := cached.Get(context.Background(), key, got); err != nil {
			t.Fatalf("call %d: Get() error = %v", i, err)
		}
		if string(got.Data["token"]) != "abc" {
			t.Fatalf("call %d: token = %q, want abc", i, got.Data["token"])
		}
	}

	if got := backend.secretGets.Load(); got != 1 {
		t.Fatalf("underlying Secret GETs = %d, want 1", got)
	}
	if got := backend.metaGets.Load(); got != 5 {
		t.Fatalf("metadata GETs = %d, want 5", got)
	}
}

func TestSecretReadCacheRotationInvalidatesOnRVChange(t *testing.T) {
	sec := makeTestSecret("ns1", "auth", "uid-1", "10", map[string][]byte{"token": []byte("v1")})
	backend := newFakeSecretBackend(t, sec)
	cached := NewSecretReadCacheClient(backend, 16)
	key := client.ObjectKey{Namespace: "ns1", Name: "auth"}

	got := &corev1.Secret{}
	if err := cached.Get(context.Background(), key, got); err != nil {
		t.Fatalf("initial Get() error = %v", err)
	}
	if string(got.Data["token"]) != "v1" {
		t.Fatalf("got %q, want v1", got.Data["token"])
	}

	// Rotate secret: same UID, new ResourceVersion.
	backend.setSecret(makeTestSecret("ns1", "auth", "uid-1", "11", map[string][]byte{"token": []byte("v2")}))

	got = &corev1.Secret{}
	if err := cached.Get(context.Background(), key, got); err != nil {
		t.Fatalf("rotated Get() error = %v", err)
	}
	if string(got.Data["token"]) != "v2" {
		t.Fatalf("got %q, want v2", got.Data["token"])
	}
	if backend.secretGets.Load() != 2 {
		t.Fatalf("underlying Secret GETs = %d, want 2", backend.secretGets.Load())
	}

	// Subsequent read hits cache with rotated value.
	got = &corev1.Secret{}
	if err := cached.Get(context.Background(), key, got); err != nil {
		t.Fatalf("cached rotated Get() error = %v", err)
	}
	if string(got.Data["token"]) != "v2" {
		t.Fatalf("got %q, want v2", got.Data["token"])
	}
	if backend.secretGets.Load() != 2 {
		t.Fatalf("underlying Secret GETs = %d, want 2", backend.secretGets.Load())
	}
}

func TestSecretReadCacheDeleteAndRecreateInvalidatesOnUIDChange(t *testing.T) {
	sec := makeTestSecret("ns1", "auth", "uid-1", "10", map[string][]byte{"token": []byte("old")})
	backend := newFakeSecretBackend(t, sec)
	cached := NewSecretReadCacheClient(backend, 16)
	key := client.ObjectKey{Namespace: "ns1", Name: "auth"}

	got := &corev1.Secret{}
	if err := cached.Get(context.Background(), key, got); err != nil {
		t.Fatalf("initial Get() error = %v", err)
	}

	// Delete + recreate with a new UID (even if ResourceVersion happens to match).
	backend.setSecret(makeTestSecret("ns1", "auth", "uid-2", "10", map[string][]byte{"token": []byte("new")}))

	got = &corev1.Secret{}
	if err := cached.Get(context.Background(), key, got); err != nil {
		t.Fatalf("recreated Get() error = %v", err)
	}
	if string(got.Data["token"]) != "new" {
		t.Fatalf("got %q, want new", got.Data["token"])
	}
	if backend.secretGets.Load() != 2 {
		t.Fatalf("underlying Secret GETs = %d, want 2", backend.secretGets.Load())
	}
}

func TestSecretReadCacheNotFoundAndErrorsEvictAndNeverCache(t *testing.T) {
	sec := makeTestSecret("ns1", "auth", "uid-1", "10", map[string][]byte{"token": []byte("v1")})
	backend := newFakeSecretBackend(t, sec)
	cached := NewSecretReadCacheClient(backend, 16)
	key := client.ObjectKey{Namespace: "ns1", Name: "auth"}

	got := &corev1.Secret{}
	if err := cached.Get(context.Background(), key, got); err != nil {
		t.Fatalf("initial Get() error = %v", err)
	}
	if backend.secretGets.Load() != 1 {
		t.Fatalf("secretGets = %d, want 1", backend.secretGets.Load())
	}

	// Delete the secret: must return NotFound, evict old entry, and never cache NotFound.
	backend.deleteSecret(key)
	for i := range 2 {
		err := cached.Get(context.Background(), key, &corev1.Secret{})
		if !apierrors.IsNotFound(err) {
			t.Fatalf("delete Get %d: err = %v, want NotFound", i, err)
		}
	}
	if backend.secretGets.Load() != 3 {
		t.Fatalf("secretGets after two NotFound reads = %d, want 3", backend.secretGets.Load())
	}

	// Restore the same UID/RV: because the old entry was evicted on NotFound, must re-fetch.
	backend.setSecret(sec)
	got = &corev1.Secret{}
	if err := cached.Get(context.Background(), key, got); err != nil {
		t.Fatalf("restored Get() error = %v", err)
	}
	if backend.secretGets.Load() != 4 {
		t.Fatalf("secretGets after restore = %d, want 4", backend.secretGets.Load())
	}

	// Transient API error on base.Get evicts cached entry and returns the error.
	wantErr := errors.New("apiserver timeout")
	backend.setMetaErr(errors.New("metadata unavailable"))
	backend.setGetErr(wantErr)
	if err := cached.Get(context.Background(), key, &corev1.Secret{}); !errors.Is(err, wantErr) {
		t.Fatalf("error Get() = %v, want %v", err, wantErr)
	}

	// Once recovered, entry was evicted so it must fetch once more.
	backend.setMetaErr(nil)
	backend.setGetErr(nil)
	got = &corev1.Secret{}
	if err := cached.Get(context.Background(), key, got); err != nil {
		t.Fatalf("recovered Get() error = %v", err)
	}
	if backend.secretGets.Load() != 6 {
		t.Fatalf("secretGets after recovery = %d, want 6", backend.secretGets.Load())
	}
}

func TestSecretReadCacheNamespaceIsolation(t *testing.T) {
	secA := makeTestSecret("ns-a", "shared-name", "uid-a", "1", map[string][]byte{"k": []byte("val-a")})
	secB := makeTestSecret("ns-b", "shared-name", "uid-b", "1", map[string][]byte{"k": []byte("val-b")})
	backend := newFakeSecretBackend(t, secA, secB)
	cached := NewSecretReadCacheClient(backend, 16)

	for range 3 {
		gotA := &corev1.Secret{}
		if err := cached.Get(context.Background(), client.ObjectKey{Namespace: "ns-a", Name: "shared-name"}, gotA); err != nil {
			t.Fatalf("Get ns-a error = %v", err)
		}
		gotB := &corev1.Secret{}
		if err := cached.Get(context.Background(), client.ObjectKey{Namespace: "ns-b", Name: "shared-name"}, gotB); err != nil {
			t.Fatalf("Get ns-b error = %v", err)
		}
		if string(gotA.Data["k"]) != "val-a" || string(gotB.Data["k"]) != "val-b" {
			t.Fatalf("namespace mixup: ns-a=%q ns-b=%q", gotA.Data["k"], gotB.Data["k"])
		}
	}
	if backend.secretGets.Load() != 2 {
		t.Fatalf("secretGets = %d, want 2", backend.secretGets.Load())
	}
}

func TestSecretReadCacheDeepCopyMutationSafety(t *testing.T) {
	sec := makeTestSecret("ns1", "auth", "uid-1", "1", map[string][]byte{"token": []byte("original")})
	backend := newFakeSecretBackend(t, sec)
	cached := NewSecretReadCacheClient(backend, 16)
	key := client.ObjectKey{Namespace: "ns1", Name: "auth"}

	// Mutate first result (cache miss path).
	first := &corev1.Secret{}
	if err := cached.Get(context.Background(), key, first); err != nil {
		t.Fatalf("first Get() error = %v", err)
	}
	first.Data["token"][0] = 'X'
	first.Data["injected"] = []byte("bad")
	first.Labels["app"] = "mutated"

	// Mutate second result (cache hit path).
	second := &corev1.Secret{}
	if err := cached.Get(context.Background(), key, second); err != nil {
		t.Fatalf("second Get() error = %v", err)
	}
	if string(second.Data["token"]) != "original" {
		t.Fatalf("cache corrupted on miss mutation: got %q", second.Data["token"])
	}
	if _, ok := second.Data["injected"]; ok {
		t.Fatal("injected key leaked into cache")
	}
	if second.Labels["app"] != "test" {
		t.Fatalf("label corrupted: got %q", second.Labels["app"])
	}
	second.Data["token"][0] = 'Y'

	// Third read must still see pristine original data.
	third := &corev1.Secret{}
	if err := cached.Get(context.Background(), key, third); err != nil {
		t.Fatalf("third Get() error = %v", err)
	}
	if string(third.Data["token"]) != "original" {
		t.Fatalf("cache corrupted on hit mutation: got %q", third.Data["token"])
	}
	if backend.secretGets.Load() != 1 {
		t.Fatalf("secretGets = %d, want 1", backend.secretGets.Load())
	}
}

func TestSecretReadCacheLRUEviction(t *testing.T) {
	secA := makeTestSecret("ns1", "a", "uid-a", "1", map[string][]byte{"v": []byte("a")})
	secB := makeTestSecret("ns1", "b", "uid-b", "1", map[string][]byte{"v": []byte("b")})
	secC := makeTestSecret("ns1", "c", "uid-c", "1", map[string][]byte{"v": []byte("c")})
	backend := newFakeSecretBackend(t, secA, secB, secC)
	cached := NewSecretReadCacheClient(backend, 2)

	keyA := client.ObjectKey{Namespace: "ns1", Name: "a"}
	keyB := client.ObjectKey{Namespace: "ns1", Name: "b"}
	keyC := client.ObjectKey{Namespace: "ns1", Name: "c"}

	// Fill cache: [B, A] (B most recent, A least recent).
	if err := cached.Get(context.Background(), keyA, &corev1.Secret{}); err != nil {
		t.Fatal(err)
	}
	if err := cached.Get(context.Background(), keyB, &corev1.Secret{}); err != nil {
		t.Fatal(err)
	}
	// Touch A so order becomes [A, B] (B least recent).
	if err := cached.Get(context.Background(), keyA, &corev1.Secret{}); err != nil {
		t.Fatal(err)
	}
	if backend.secretGets.Load() != 2 {
		t.Fatalf("secretGets = %d, want 2", backend.secretGets.Load())
	}

	// Insert C: should evict B, keeping [C, A].
	if err := cached.Get(context.Background(), keyC, &corev1.Secret{}); err != nil {
		t.Fatal(err)
	}
	if backend.secretGets.Load() != 3 {
		t.Fatalf("secretGets = %d, want 3", backend.secretGets.Load())
	}

	// A should still hit cache.
	if err := cached.Get(context.Background(), keyA, &corev1.Secret{}); err != nil {
		t.Fatal(err)
	}
	if backend.secretGets.Load() != 3 {
		t.Fatalf("expected A to remain cached, secretGets = %d", backend.secretGets.Load())
	}

	// B was evicted, so reading B must hit backend.
	if err := cached.Get(context.Background(), keyB, &corev1.Secret{}); err != nil {
		t.Fatal(err)
	}
	if backend.secretGets.Load() != 4 {
		t.Fatalf("expected B to be evicted, secretGets = %d, want 4", backend.secretGets.Load())
	}
}

func TestSecretReadCacheOversizedSecretSkippedAndEvictsOld(t *testing.T) {
	small := makeTestSecret("ns1", "big", "uid-1", "1", map[string][]byte{"k": []byte("small")})
	backend := newFakeSecretBackend(t, small)
	cached := NewSecretReadCacheClient(backend, 16)
	key := client.ObjectKey{Namespace: "ns1", Name: "big"}

	if err := cached.Get(context.Background(), key, &corev1.Secret{}); err != nil {
		t.Fatal(err)
	}
	if backend.secretGets.Load() != 1 {
		t.Fatalf("secretGets = %d, want 1", backend.secretGets.Load())
	}

	// Rotate to oversized (>256 KiB): must not be cached and must evict the prior entry.
	bigPayload := bytes.Repeat([]byte("a"), maxCachedSecretBytes+1)
	backend.setSecret(makeTestSecret("ns1", "big", "uid-1", "2", map[string][]byte{"k": bigPayload}))

	for range 2 {
		got := &corev1.Secret{}
		if err := cached.Get(context.Background(), key, got); err != nil {
			t.Fatal(err)
		}
		if len(got.Data["k"]) != len(bigPayload) {
			t.Fatalf("payload len = %d, want %d", len(got.Data["k"]), len(bigPayload))
		}
	}
	if backend.secretGets.Load() != 3 {
		t.Fatalf("oversized secret should bypass cache: secretGets = %d, want 3", backend.secretGets.Load())
	}
}

func TestSecretReadCacheFallbacksAndPassThrough(t *testing.T) {
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "ns1", Name: "cfg"}, Data: map[string]string{"a": "b"}}
	sec := makeTestSecret("ns1", "auth", "uid-1", "1", map[string][]byte{"token": []byte("v1")})
	noUID := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns1", Name: "nouid"}, Data: map[string][]byte{"k": []byte("v")}}
	backend := newFakeSecretBackend(t, cm, sec, noUID)
	cached := NewSecretReadCacheClient(backend, 16)

	// Non-Secret delegates directly.
	gotCM := &corev1.ConfigMap{}
	if err := cached.Get(context.Background(), client.ObjectKey{Namespace: "ns1", Name: "cfg"}, gotCM); err != nil {
		t.Fatalf("ConfigMap Get() error = %v", err)
	}
	if backend.otherGets.Load() != 1 || backend.metaGets.Load() != 0 {
		t.Fatalf("ConfigMap should bypass cache: otherGets=%d metaGets=%d", backend.otherGets.Load(), backend.metaGets.Load())
	}

	// Secret without UID/RV falls through without caching.
	for range 2 {
		if err := cached.Get(context.Background(), client.ObjectKey{Namespace: "ns1", Name: "nouid"}, &corev1.Secret{}); err != nil {
			t.Fatal(err)
		}
	}
	if backend.secretGets.Load() != 2 {
		t.Fatalf("secret without UID/RV should not be cached: secretGets = %d, want 2", backend.secretGets.Load())
	}

	// Metadata lookup failure falls through gracefully to base.Get.
	backend.setMetaErr(errors.New("no metadata informer"))
	for range 2 {
		got := &corev1.Secret{}
		if err := cached.Get(context.Background(), client.ObjectKey{Namespace: "ns1", Name: "auth"}, got); err != nil {
			t.Fatalf("fallback Get() error = %v", err)
		}
		if string(got.Data["token"]) != "v1" {
			t.Fatalf("token = %q, want v1", got.Data["token"])
		}
	}
	if backend.secretGets.Load() != 4 {
		t.Fatalf("metadata failure should fall through to base.Get: secretGets = %d, want 4", backend.secretGets.Load())
	}
}

func TestSecretReadCacheConcurrentAccess(t *testing.T) {
	sec := makeTestSecret("ns1", "auth", "uid-1", "1", map[string][]byte{"token": []byte("v1")})
	backend := newFakeSecretBackend(t, sec)
	cached := NewSecretReadCacheClient(backend, 8)
	key := client.ObjectKey{Namespace: "ns1", Name: "auth"}

	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 50 {
				if id == 0 && i%10 == 0 {
					rv := fmt.Sprintf("%d", i+2)
					backend.setSecret(makeTestSecret("ns1", "auth", "uid-1", rv, map[string][]byte{"token": []byte("v" + rv)}))
				}
				got := &corev1.Secret{}
				if err := cached.Get(context.Background(), key, got); err != nil {
					t.Errorf("concurrent Get() error = %v", err)
					return
				}
				if len(got.Data["token"]) == 0 {
					t.Errorf("empty token returned")
					return
				}
				// Mutate returned copy to verify race safety.
				got.Data["token"][0] = 'Z'
			}
		}(g)
	}
	wg.Wait()
}

type namespaceScopedMetaReader struct {
	allowedNamespace string
	inner            client.Reader
}

func (r *namespaceScopedMetaReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if key.Namespace != r.allowedNamespace {
		return fmt.Errorf("namespace %q is not watched by this cache", key.Namespace)
	}
	return r.inner.Get(ctx, key, obj, opts...)
}

func (r *namespaceScopedMetaReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	return r.inner.List(ctx, list, opts...)
}

func TestSecretReadCacheNamespaceScopedMetadataReader(t *testing.T) {
	inScope := makeTestSecret("tenant-a", "auth", "uid-a", "10", map[string][]byte{"token": []byte("in-scope")})
	outOfScope := makeTestSecret("tenant-b", "shared", "uid-b", "20", map[string][]byte{"token": []byte("out-of-scope")})
	backend := newFakeSecretBackend(t, inScope, outOfScope)
	metaReader := &namespaceScopedMetaReader{
		allowedNamespace: "tenant-a",
		inner:            backend,
	}
	cached := NewSecretReadCacheClientWithMetadataReader(backend, metaReader, 16)

	// In-scope Secret is cached and served via metadata RV validation without repeat base GETs.
	for range 3 {
		got := &corev1.Secret{}
		if err := cached.Get(context.Background(), client.ObjectKey{Namespace: "tenant-a", Name: "auth"}, got); err != nil {
			t.Fatalf("in-scope Get() error = %v", err)
		}
		if string(got.Data["token"]) != "in-scope" {
			t.Fatalf("in-scope token = %q, want in-scope", got.Data["token"])
		}
	}
	if backend.secretGets.Load() != 1 {
		t.Fatalf("in-scope underlying Secret GETs = %d, want 1", backend.secretGets.Load())
	}

	// Out-of-scope Secret gracefully falls back to base client when namespace-scoped cache rejects metadata lookup.
	for range 2 {
		got := &corev1.Secret{}
		if err := cached.Get(context.Background(), client.ObjectKey{Namespace: "tenant-b", Name: "shared"}, got); err != nil {
			t.Fatalf("out-of-scope Get() error = %v", err)
		}
		if string(got.Data["token"]) != "out-of-scope" {
			t.Fatalf("out-of-scope token = %q, want out-of-scope", got.Data["token"])
		}
	}
	if backend.secretGets.Load() != 3 {
		t.Fatalf("out-of-scope should fall back cleanly to base GETs: total = %d, want 3", backend.secretGets.Load())
	}
}
