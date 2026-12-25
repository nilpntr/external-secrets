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

package fake

import (
	"context"
	"fmt"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	esv1alpha1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1alpha1"
	testingfake "github.com/external-secrets/external-secrets/runtime/testing/fake"
)

func TestFakeProviderNamespaceAndKindIsolation(t *testing.T) {
	p := &Provider{}
	if !p.SupportsConcurrentReads() {
		t.Fatal("expected fake Provider to support concurrent reads")
	}

	storeA := &esv1.SecretStore{
		TypeMeta:   metav1.TypeMeta{Kind: esv1.SecretStoreKind},
		ObjectMeta: metav1.ObjectMeta{Name: "shared-name", Namespace: "ns-a"},
		Spec: esv1.SecretStoreSpec{
			Provider: &esv1.SecretStoreProvider{
				Fake: &esv1.FakeProvider{
					Data: []esv1.FakeProviderData{{Key: "k", Value: "from-ns-a"}},
				},
			},
		},
	}
	storeB := &esv1.SecretStore{
		TypeMeta:   metav1.TypeMeta{Kind: esv1.SecretStoreKind},
		ObjectMeta: metav1.ObjectMeta{Name: "shared-name", Namespace: "ns-b"},
		Spec: esv1.SecretStoreSpec{
			Provider: &esv1.SecretStoreProvider{
				Fake: &esv1.FakeProvider{
					Data: []esv1.FakeProviderData{{Key: "k", Value: "from-ns-b"}},
				},
			},
		},
	}
	clusterStore := &esv1.ClusterSecretStore{
		TypeMeta:   metav1.TypeMeta{Kind: esv1.ClusterSecretStoreKind},
		ObjectMeta: metav1.ObjectMeta{Name: "shared-name"},
		Spec: esv1.SecretStoreSpec{
			Provider: &esv1.SecretStoreProvider{
				Fake: &esv1.FakeProvider{
					Data: []esv1.FakeProviderData{{Key: "k", Value: "from-cluster"}},
				},
			},
		},
	}

	ctx := context.Background()
	clA, err := p.NewClient(ctx, storeA, nil, "ns-a")
	if err != nil {
		t.Fatal(err)
	}
	clB, err := p.NewClient(ctx, storeB, nil, "ns-b")
	if err != nil {
		t.Fatal(err)
	}
	clC, err := p.NewClient(ctx, clusterStore, nil, "ns-a")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		cl   esv1.SecretsClient
		want string
	}{
		{"ns-a", clA, "from-ns-a"},
		{"ns-b", clB, "from-ns-b"},
		{"cluster", clC, "from-cluster"},
	} {
		got, err := tc.cl.GetSecret(ctx, esv1.ExternalSecretDataRemoteRef{Key: "k"})
		if err != nil {
			t.Fatalf("%s GetSecret error: %v", tc.name, err)
		}
		if string(got) != tc.want {
			t.Fatalf("%s got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestFakeProviderConcurrentAccessRace(t *testing.T) {
	p := &Provider{}
	ctx := context.Background()

	mkStore := func(ns string) *esv1.SecretStore {
		return &esv1.SecretStore{
			TypeMeta:   metav1.TypeMeta{Kind: esv1.SecretStoreKind},
			ObjectMeta: metav1.ObjectMeta{Name: "store", Namespace: ns},
			Spec: esv1.SecretStoreSpec{
				Provider: &esv1.SecretStoreProvider{
					Fake: &esv1.FakeProvider{
						Data: []esv1.FakeProviderData{
							{Key: "k1", Value: `{"a":"1","b":"2"}`},
							{Key: "k2", Value: "plain"},
						},
					},
				},
			},
		}
	}

	var wg sync.WaitGroup
	for g := range 32 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ns := fmt.Sprintf("ns-%d", id%4)
			store := mkStore(ns)
			for i := range 50 {
				cl, err := p.NewClient(ctx, store, nil, ns)
				if err != nil {
					t.Errorf("NewClient error: %v", err)
					return
				}
				if _, err := cl.GetSecret(ctx, esv1.ExternalSecretDataRemoteRef{Key: "k2"}); err != nil {
					t.Errorf("GetSecret error: %v", err)
					return
				}
				if _, err := cl.GetSecretMap(ctx, esv1.ExternalSecretDataRemoteRef{Key: "k1"}); err != nil {
					t.Errorf("GetSecretMap error: %v", err)
					return
				}
				if _, err := cl.GetAllSecrets(ctx, esv1.ExternalSecretFind{Name: &esv1.FindName{RegExp: "k.*"}}); err != nil {
					t.Errorf("GetAllSecrets error: %v", err)
					return
				}
				pushedKey := fmt.Sprintf("pushed-%d-%d", id, i)
				_ = cl.PushSecret(ctx, &corev1.Secret{Data: map[string][]byte{"s": []byte("v")}}, testingfake.PushSecretData{
					SecretKey: "s",
					RemoteKey: pushedKey,
				})
				_, _ = cl.SecretExists(ctx, esv1alpha1.PushSecretRemoteRef{RemoteKey: pushedKey})
			}
		}(g)
	}
	wg.Wait()
}
