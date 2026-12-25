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
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/PaesslerAG/jsonpath"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"
)

func TestIsSimpleJSONPath(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"$.value", true},
		{"$.data.password", true},
		{"$.a.b.c", true},
		{"$._private.key_123.A_B", true},
		{"$", false},
		{"$.", false},
		{"$..value", false},
		{"$.a..b", false},
		{"$.a.", false},
		{"$.0", false},
		{"$.items.0", false},
		{"$.items[0].password", false},
		{"$.data.*", false},
		{"$.items[?(@.name==\"a\")].val", false},
		{"$['data']['password']", false},
		{"$.a-b", false},
		{"$.a b", false},
		{"data.password", false},
		{"", false},
	}

	for _, tt := range tests {
		if got := isSimpleJSONPath(tt.path); got != tt.want {
			t.Errorf("isSimpleJSONPath(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

func TestGetJSONPathParityWithPaessler(t *testing.T) {
	docs := map[string]string{
		"object": `{
			"str": "hello",
			"emptyStr": "",
			"num": 42,
			"float": 3.14,
			"boolTrue": true,
			"boolFalse": false,
			"nullVal": null,
			"emptyMap": {},
			"emptyArr": [],
			"length": "len-field",
			"true": "true-field",
			"false": "false-field",
			"null": "null-field",
			"data": {
				"password": "s3cr3t",
				"nested_1": {"deep_2": "found"},
				"nullLeaf": null,
				"arr": [1, 2, 3]
			},
			"items": [
				{"name": "a", "val": "v1"},
				{"name": "b", "val": "v2"}
			],
			"hyphen-key": "hval",
			"0": "zero-key"
		}`,
		"arrayRoot": `[{"value": "a"}, {"value": "b"}]`,
		"primitive": `"just-a-string"`,
		"nullRoot":  `null`,
	}

	paths := []string{
		"$.str",
		"$.emptyStr",
		"$.num",
		"$.float",
		"$.boolTrue",
		"$.boolFalse",
		"$.nullVal",
		"$.emptyMap",
		"$.emptyArr",
		"$.length",
		"$.true",
		"$.false",
		"$.null",
		"$.data",
		"$.data.password",
		"$.data.nested_1.deep_2",
		"$.data.nullLeaf",
		"$.data.arr",
		"$.missing",
		"$.data.missing",
		"$.data.password.tooDeep",
		"$.nullVal.child",
		"$.items.val",
		"$.items[0].val",
		"$.items[?(@.name==\"b\")].val",
		"$..password",
		"$.data.*",
		"$['hyphen-key']",
		"$.0",
		"$",
		"$.",
		"$.data.",
		"$.a..b",
	}

	for docName, raw := range docs {
		var parsed any
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
			t.Fatalf("unmarshal %s: %v", docName, err)
		}
		for _, p := range paths {
			got, gotErr := GetJSONPath(p, parsed)
			want, wantErr := jsonpath.Get(p, parsed)
			if (gotErr != nil) != (wantErr != nil) {
				t.Errorf("doc=%s path=%q: err mismatch: gotErr=%v (val=%#v), wantErr=%v (val=%#v)",
					docName, p, gotErr, got, wantErr, want)
				continue
			}
			if gotErr == nil && !jsonPathValuesEqual(p, got, want) {
				t.Errorf("doc=%s path=%q: value mismatch:\n got: %#v (%T)\nwant: %#v (%T)",
					docName, p, got, got, want, want)
			}
		}
	}
}

func jsonPathValuesEqual(path string, got, want any) bool {
	if reflect.DeepEqual(got, want) {
		return true
	}
	// Wildcard object traversal (e.g. "$.data.*") iterates a Go map in randomized order.
	if !strings.Contains(path, "*") {
		return false
	}
	gotSlice, ok1 := got.([]any)
	wantSlice, ok2 := want.([]any)
	if !ok1 || !ok2 || len(gotSlice) != len(wantSlice) {
		return false
	}
	encodeSorted := func(items []any) ([]string, bool) {
		out := make([]string, len(items))
		for i, v := range items {
			b, err := json.Marshal(v)
			if err != nil {
				return nil, false
			}
			out[i] = string(b)
		}
		slices.Sort(out)
		return out, true
	}
	a, ok1 := encodeSorted(gotSlice)
	b, ok2 := encodeSorted(wantSlice)
	return ok1 && ok2 && slices.Equal(a, b)
}

type countingSecretClient struct {
	client.Client
	gets atomic.Int64
}

func (c *countingSecretClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*corev1.Secret); ok {
		c.gets.Add(1)
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func TestGetStoreSecretMemoizationAndConcurrency(t *testing.T) {
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "default",
			Name:      "auth-secret",
			Labels:    map[string]string{"external-secrets.io/type": "webhook"},
		},
		Data: map[string][]byte{"token": []byte("v1")},
	}
	kube := &countingSecretClient{
		Client: fake.NewClientBuilder().WithObjects(sec).Build(),
	}

	wh := &Webhook{
		Kube:          kube,
		Namespace:     "default",
		EnforceLabels: true,
	}
	ref := esmeta.SecretKeySelector{Name: "auth-secret"}

	// Concurrent fetches on the same per-reconcile Webhook must hit Kube.Get only once.
	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	tokens := make(chan string, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := wh.getStoreSecret(context.Background(), ref)
			if err != nil {
				errs <- err
				return
			}
			tokens <- string(s.Data["token"])
		}()
	}
	wg.Wait()
	close(errs)
	close(tokens)

	for err := range errs {
		t.Fatalf("unexpected error: %v", err)
	}
	for tok := range tokens {
		if tok != "v1" {
			t.Fatalf("got token %q, want v1", tok)
		}
	}
	if gets := kube.gets.Load(); gets != 1 {
		t.Fatalf("expected 1 Secret GET across %d concurrent calls, got %d", workers, gets)
	}

	// Secret rotation is seen immediately by a fresh per-reconcile Webhook instance.
	var updated corev1.Secret
	if err := kube.Client.Get(context.Background(), client.ObjectKey{Namespace: "default", Name: "auth-secret"}, &updated); err != nil {
		t.Fatalf("get secret: %v", err)
	}
	updated.Data["token"] = []byte("v2")
	if err := kube.Client.Update(context.Background(), &updated); err != nil {
		t.Fatalf("update secret: %v", err)
	}

	whNext := &Webhook{
		Kube:          kube,
		Namespace:     "default",
		EnforceLabels: true,
	}
	sNext, err := whNext.getStoreSecret(context.Background(), ref)
	if err != nil {
		t.Fatalf("next reconcile getStoreSecret error: %v", err)
	}
	if string(sNext.Data["token"]) != "v2" {
		t.Fatalf("got rotated token %q, want v2", sNext.Data["token"])
	}
	if gets := kube.gets.Load(); gets != 2 {
		t.Fatalf("expected 2 total Secret GETs after fresh Webhook, got %d", gets)
	}
}

func TestGetStoreSecretDoesNotCacheErrors(t *testing.T) {
	kube := &countingSecretClient{
		Client: fake.NewClientBuilder().Build(),
	}
	ns := "auth-ns"
	wh := &Webhook{
		Kube:          kube,
		Namespace:     "default",
		ClusterScoped: true,
		EnforceLabels: true,
	}

	// 1. Missing namespace on ClusterScoped returns error and does not call Kube.Get.
	if _, err := wh.getStoreSecret(context.Background(), esmeta.SecretKeySelector{Name: "s1"}); err == nil {
		t.Fatal("expected error for missing namespace on ClusterScoped webhook")
	}
	if kube.gets.Load() != 0 {
		t.Fatalf("expected 0 gets for missing namespace, got %d", kube.gets.Load())
	}

	// 2. NotFound error is not cached.
	ref := esmeta.SecretKeySelector{Name: "s1", Namespace: &ns}
	if _, err := wh.getStoreSecret(context.Background(), ref); err == nil {
		t.Fatal("expected NotFound error")
	}
	if kube.gets.Load() != 1 {
		t.Fatalf("expected 1 get, got %d", kube.gets.Load())
	}

	// 3. Create secret without required label -> EnforceLabels error is not cached.
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      "s1",
		},
		Data: map[string][]byte{"k": []byte("v")},
	}
	if err := kube.Client.Create(context.Background(), sec); err != nil {
		t.Fatalf("create secret: %v", err)
	}
	if _, err := wh.getStoreSecret(context.Background(), ref); err == nil {
		t.Fatal("expected EnforceLabels error when label is missing")
	}
	if kube.gets.Load() != 2 {
		t.Fatalf("expected 2 gets, got %d", kube.gets.Load())
	}

	// 4. Add wrong label value -> error is not cached.
	sec.Labels = map[string]string{"external-secrets.io/type": "other"}
	if err := kube.Client.Update(context.Background(), sec); err != nil {
		t.Fatalf("update secret: %v", err)
	}
	if _, err := wh.getStoreSecret(context.Background(), ref); err == nil {
		t.Fatal("expected EnforceLabels error when label value is wrong")
	}
	if kube.gets.Load() != 3 {
		t.Fatalf("expected 3 gets, got %d", kube.gets.Load())
	}

	// 5. Fix label -> succeeds and IS cached on subsequent call.
	sec.Labels = map[string]string{"external-secrets.io/type": "webhook"}
	if err := kube.Client.Update(context.Background(), sec); err != nil {
		t.Fatalf("update secret: %v", err)
	}
	got, err := wh.getStoreSecret(context.Background(), ref)
	if err != nil {
		t.Fatalf("expected success after fixing label, got %v", err)
	}
	if string(got.Data["k"]) != "v" {
		t.Fatalf("got %q, want v", got.Data["k"])
	}
	if kube.gets.Load() != 4 {
		t.Fatalf("expected 4 gets, got %d", kube.gets.Load())
	}

	// Cached hit now.
	if _, err := wh.getStoreSecret(context.Background(), ref); err != nil {
		t.Fatalf("cached call failed: %v", err)
	}
	if kube.gets.Load() != 4 {
		t.Fatalf("expected cached call not to hit Kube.Get, got %d", kube.gets.Load())
	}
}
