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

package webhookconfig

import (
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestReadyCheckConcurrentRaceFree(t *testing.T) {
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatalf("add clientgo scheme: %v", err)
	}

	eps := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "webhook-slice",
			Namespace: "default",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "webhook"},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.0.0.1"},
			Conditions: discoveryv1.EndpointConditions{Ready: new(true)},
		}},
	}
	c := fakeclient.NewClientBuilder().WithScheme(s).WithObjects(eps).Build()

	leaderCh := make(chan struct{})
	rec := New(c, s, leaderCh, logr.Discard(), Opts{
		SvcName:         "webhook",
		SvcNamespace:    "default",
		RequeueInterval: time.Minute,
	})

	// Before leader election, ReadyCheck must return nil even when webhookReady is false.
	if err := rec.ReadyCheck(nil); err != nil {
		t.Fatalf("expected nil before leader election, got %v", err)
	}

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				_ = rec.ReadyCheck(nil)
			}
		}()
	}
	close(leaderCh)
	rec.webhookReadyMu.Lock()
	rec.webhookReady = true
	rec.webhookReadyMu.Unlock()
	wg.Wait()

	if err := rec.ReadyCheck(nil); err != nil {
		t.Fatalf("expected ReadyCheck to succeed after leader election and webhookReady, got %v", err)
	}
}
