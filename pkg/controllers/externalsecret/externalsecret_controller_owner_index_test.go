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

package externalsecret

import (
	"context"

	"github.com/go-logr/logr"
	v1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/metrics/server"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// The fake client serves no field index for metadata, so this needs the cache of a real manager.
var _ = Describe("Secret owner index", func() {
	It("deletes only the orphans of the ExternalSecret", func() {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		mgr, err := ctrl.NewManager(cfg, ctrl.Options{Scheme: scheme.Scheme, Metrics: server.Options{BindAddress: "0"}})
		Expect(err).NotTo(HaveOccurred())
		r := &Reconciler{Client: mgr.GetClient(), Log: logr.Discard(), Scheme: scheme.Scheme}
		Expect(r.SetupWithManager(ctx, mgr, controller.Options{SkipNameValidation: new(true)})).To(Succeed())
		Expect(r.ownerIndexEnabled).To(BeTrue())

		namespace := &v1.Namespace{GenerateName: "owner-index-"}
		Expect(k8sClient.Create(ctx, namespace)).To(Succeed())
		other := &v1.Namespace{GenerateName: "owner-index-other-"}
		Expect(k8sClient.Create(ctx, other)).To(Succeed())

		target := secretWithOwnerLabel("target", namespace.Name, "es")
		orphan := secretWithOwnerLabel("orphan", namespace.Name, "es")
		foreign := secretWithOwnerLabel("foreign", namespace.Name, "other-es")
		// same label as the orphan, in a namespace the ExternalSecret is not in
		elsewhere := secretWithOwnerLabel("elsewhere", other.Name, "es")
		elsewhere.Labels[esv1.LabelOwner] = orphan.Labels[esv1.LabelOwner]
		for _, secret := range []*v1.Secret{target, orphan, foreign, elsewhere} {
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())
		}

		go func() {
			defer GinkgoRecover()
			Expect(mgr.GetCache().Start(ctx)).To(Succeed())
		}()
		Expect(mgr.GetCache().WaitForCacheSync(ctx)).To(BeTrue())

		es := &esv1.ExternalSecret{Name: "es", Namespace: namespace.Name}
		Expect(r.deleteOrphanedSecrets(ctx, logr.Discard(), es, target.Name)).To(Succeed())

		live := &v1.Secret{}
		Expect(client.IgnoreNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(orphan), live))).To(Succeed())
		Expect(live.Name).To(BeEmpty(), "the orphan must be deleted")
		for _, secret := range []*v1.Secret{target, foreign, elsewhere} {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(secret), live)).To(Succeed())
		}
	})
})
