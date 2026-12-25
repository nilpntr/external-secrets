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

package esmetrics

import (
	"maps"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	ctrlmetrics "github.com/external-secrets/external-secrets/pkg/controllers/metrics"
)

func TestDeleteSyncSeries(t *testing.T) {
	for name, extended := range map[string]bool{"default labels": false, "extended labels": true} {
		t.Run(name, func(t *testing.T) {
			oldCounters, oldGauges := counterVecMetrics, gaugeVecMetrics
			setUpLabelNames := func(extended bool) {
				// SetUpLabelNames does not remove the extended labels that an earlier call added
				clear(ctrlmetrics.NonConditionMetricLabels)
				clear(ctrlmetrics.ConditionMetricLabels)
				ctrlmetrics.SetUpLabelNames(extended)
			}
			setUpLabelNames(extended)
			t.Cleanup(func() {
				counterVecMetrics, gaugeVecMetrics = oldCounters, oldGauges
				setUpLabelNames(false)
			})
			calls := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "calls"}, ctrlmetrics.NonConditionMetricLabelNames)
			errs := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "errors"}, ctrlmetrics.NonConditionMetricLabelNames)
			duration := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "duration"}, ctrlmetrics.NonConditionMetricLabelNames)
			counterVecMetrics = map[string]*prometheus.CounterVec{SyncCallsKey: calls, SyncCallsErrorKey: errs}
			gaugeVecMetrics = map[string]*prometheus.GaugeVec{ExternalSecretReconcileDurationKey: duration}

			publish := func(name string, esLabels map[string]string) {
				labels := ctrlmetrics.RefineNonConditionMetricLabels(map[string]string{"name": name, "namespace": "ns"})
				if esLabels != nil {
					labels = ctrlmetrics.RefineLabels(labels, esLabels)
					TrackSyncSeries("ns", name, labels)
				}
				calls.With(labels).Inc()
				errs.With(labels).Inc()
				duration.With(labels).Set(1)
			}
			requireSeries := func(want int) {
				t.Helper()
				for metric, c := range map[string]prometheus.Collector{"calls": calls, "errors": errs, "duration": duration} {
					if got := testutil.CollectAndCount(c); got != want {
						t.Errorf("%s has %d series, want %d", metric, got, want)
					}
				}
			}

			publish("es", nil)
			publish("other", nil)
			want := 2
			if extended {
				labels := map[string]string{"app.kubernetes.io/version": "1"}
				publish("es", maps.Clone(labels))
				publish("es", maps.Clone(labels)) // the same series
				labels["app.kubernetes.io/version"] = "2"
				publish("es", labels)
				publish("es", map[string]string{"name": "overridden"})
				want = 5
			}
			requireSeries(want)

			DeleteSyncSeries("ns", "es")
			requireSeries(1)
			DeleteSyncSeries("ns", "es")
			DeleteSyncSeries("ns", "other")
			requireSeries(0)
			if n := len(extendedSyncSeries.labels); n != 0 {
				t.Errorf("%d ExternalSecrets are still tracked", n)
			}
		})
	}
}
