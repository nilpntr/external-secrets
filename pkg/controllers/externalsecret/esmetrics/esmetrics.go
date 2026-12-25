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

// Package esmetrics provides metrics functionality for the ExternalSecret controller
package esmetrics

import (
	"maps"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	ctrlmetrics "github.com/external-secrets/external-secrets/pkg/controllers/metrics"
)

const (
	// ExternalSecretSubsystem is the subsystem for the external-secret controller.
	ExternalSecretSubsystem = "externalsecret"
	// SyncCallsKey is the metric key for sync calls.
	SyncCallsKey = "sync_calls_total"
	// SyncCallsErrorKey is the metric key for sync call errors.
	SyncCallsErrorKey = "sync_calls_error"
	// ExternalSecretStatusConditionKey is the metric key for the external secret status condition.
	ExternalSecretStatusConditionKey = "status_condition"
	// ExternalSecretReconcileDurationKey is the metric key for the external secret reconcile duration.
	ExternalSecretReconcileDurationKey = "reconcile_duration"
)

var counterVecMetrics = map[string]*prometheus.CounterVec{}

var gaugeVecMetrics = map[string]*prometheus.GaugeVec{}

// SetUpMetrics is called at the root to set-up the metric logic using the
// config flags provided.
func SetUpMetrics() {
	// Obtain the prometheus metrics and register
	syncCallsTotal := prometheus.NewCounterVec(prometheus.CounterOpts{
		Subsystem: ExternalSecretSubsystem,
		Name:      SyncCallsKey,
		Help:      "Total number of the External Secret sync calls",
	}, ctrlmetrics.NonConditionMetricLabelNames)

	syncCallsError := prometheus.NewCounterVec(prometheus.CounterOpts{
		Subsystem: ExternalSecretSubsystem,
		Name:      SyncCallsErrorKey,
		Help:      "Total number of the External Secret sync errors",
	}, ctrlmetrics.NonConditionMetricLabelNames)

	externalSecretCondition := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Subsystem: ExternalSecretSubsystem,
		Name:      ExternalSecretStatusConditionKey,
		Help:      "The status condition of a specific External Secret",
	}, ctrlmetrics.ConditionMetricLabelNames)

	externalSecretReconcileDuration := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Subsystem: ExternalSecretSubsystem,
		Name:      ExternalSecretReconcileDurationKey,
		Help:      "The duration time to reconcile the External Secret",
	}, ctrlmetrics.NonConditionMetricLabelNames)

	metrics.Registry.MustRegister(syncCallsTotal, syncCallsError, externalSecretCondition, externalSecretReconcileDuration)

	counterVecMetrics = map[string]*prometheus.CounterVec{
		SyncCallsKey:      syncCallsTotal,
		SyncCallsErrorKey: syncCallsError,
	}

	gaugeVecMetrics = map[string]*prometheus.GaugeVec{
		ExternalSecretStatusConditionKey:   externalSecretCondition,
		ExternalSecretReconcileDurationKey: externalSecretReconcileDuration,
	}
}

// UpdateExternalSecretCondition is a function that updates the condition of an external secret.
func UpdateExternalSecretCondition(es *esv1.ExternalSecret, condition *esv1.ExternalSecretStatusCondition, value float64) {
	externalSecretCondition := GetGaugeVec(ExternalSecretStatusConditionKey)
	var lvsBuf [16]string
	lvs := ctrlmetrics.ConditionLabelValues(lvsBuf[:0], es.Name, es.Namespace, string(condition.Type), string(condition.Status), es.Labels)
	// When es.Labels overrides "name" or "namespace", keep index keys aligned with
	// what SetConditionSeries records (the refined label values).
	labelName, labelNamespace := es.Name, es.Namespace
	if len(lvs) >= 2 && len(ctrlmetrics.ConditionMetricLabelNames) >= 2 &&
		ctrlmetrics.ConditionMetricLabelNames[0] == "name" && ctrlmetrics.ConditionMetricLabelNames[1] == "namespace" {
		labelName = lvs[0]
		labelNamespace = lvs[1]
	}

	switch condition.Type {
	case esv1.ExternalSecretDeleted:
		// Remove condition=Ready metrics when the object gets deleted.
		ctrlmetrics.DeleteConditionSeriesKey(externalSecretCondition, es.Namespace, es.Name, string(esv1.ExternalSecretReady), string(v1.ConditionFalse))
		ctrlmetrics.DeleteConditionSeriesKey(externalSecretCondition, es.Namespace, es.Name, string(esv1.ExternalSecretReady), string(v1.ConditionTrue))

	case esv1.ExternalSecretReady:
		// Remove condition=Deleted metrics when the object gets ready.
		ctrlmetrics.DeleteConditionSeriesKey(externalSecretCondition, es.Namespace, es.Name, string(esv1.ExternalSecretDeleted), string(v1.ConditionFalse))
		ctrlmetrics.DeleteConditionSeriesKey(externalSecretCondition, es.Namespace, es.Name, string(esv1.ExternalSecretDeleted), string(v1.ConditionTrue))

		// Toggle opposite Status to 0, removing any stale series with old labels.
		switch condition.Status {
		case v1.ConditionFalse:
			var oppBuf [16]string
			oppLvs := ctrlmetrics.ConditionLabelValues(oppBuf[:0], es.Name, es.Namespace, string(esv1.ExternalSecretReady), string(v1.ConditionTrue), es.Labels)
			if labelName == es.Name && labelNamespace == es.Namespace {
				ctrlmetrics.ReplaceConditionSeriesValues(externalSecretCondition, labelNamespace, labelName, string(esv1.ExternalSecretReady), string(v1.ConditionTrue), oppLvs, 0)
			} else {
				ctrlmetrics.DeleteConditionSeriesKey(externalSecretCondition, es.Namespace, es.Name, string(esv1.ExternalSecretReady), string(v1.ConditionTrue))
				ctrlmetrics.SetConditionSeriesValues(externalSecretCondition, labelNamespace, labelName, string(esv1.ExternalSecretReady), string(v1.ConditionTrue), oppLvs, 0)
			}
		case v1.ConditionTrue:
			var oppBuf [16]string
			oppLvs := ctrlmetrics.ConditionLabelValues(oppBuf[:0], es.Name, es.Namespace, string(esv1.ExternalSecretReady), string(v1.ConditionFalse), es.Labels)
			if labelName == es.Name && labelNamespace == es.Namespace {
				ctrlmetrics.ReplaceConditionSeriesValues(externalSecretCondition, labelNamespace, labelName, string(esv1.ExternalSecretReady), string(v1.ConditionFalse), oppLvs, 0)
			} else {
				ctrlmetrics.DeleteConditionSeriesKey(externalSecretCondition, es.Namespace, es.Name, string(esv1.ExternalSecretReady), string(v1.ConditionFalse))
				ctrlmetrics.SetConditionSeriesValues(externalSecretCondition, labelNamespace, labelName, string(esv1.ExternalSecretReady), string(v1.ConditionFalse), oppLvs, 0)
			}
		case v1.ConditionUnknown:
			break
		default:
			break
		}

	default:
		break
	}

	ctrlmetrics.SetConditionSeriesValues(externalSecretCondition, labelNamespace, labelName, string(condition.Type), string(condition.Status), lvs, value)
}

// extendedSyncSeries holds the label sets, other than the default one, that the sync series of an
// ExternalSecret were published with. They depend on its labels, which are gone once it is deleted.
// It stays empty unless extended metric labels are enabled.
var extendedSyncSeries = struct {
	sync.Mutex
	labels map[types.NamespacedName][]prometheus.Labels
}{labels: map[types.NamespacedName][]prometheus.Labels{}}

// TrackSyncSeries records that the sync calls, sync errors and reconcile duration of an ExternalSecret
// are published with the given labels, so that DeleteSyncSeries finds them.
func TrackSyncSeries(namespace, name string, labels prometheus.Labels) {
	key := types.NamespacedName{Namespace: namespace, Name: name}

	extendedSyncSeries.Lock()
	defer extendedSyncSeries.Unlock()
	for _, known := range extendedSyncSeries.labels[key] {
		if maps.Equal(known, labels) {
			return
		}
	}
	extendedSyncSeries.labels[key] = append(extendedSyncSeries.labels[key], maps.Clone(labels))
}

// DeleteSyncSeries deletes the sync calls, sync errors and reconcile duration series of an ExternalSecret.
// It deletes them by their exact labels, as DeletePartialMatch visits every series of the metric.
func DeleteSyncSeries(namespace, name string) {
	key := types.NamespacedName{Namespace: namespace, Name: name}

	extendedSyncSeries.Lock()
	series := extendedSyncSeries.labels[key]
	delete(extendedSyncSeries.labels, key)
	extendedSyncSeries.Unlock()

	series = append(series, ctrlmetrics.RefineNonConditionMetricLabels(map[string]string{"name": name, "namespace": namespace}))
	for _, labels := range series {
		GetCounterVec(SyncCallsKey).Delete(labels)
		GetCounterVec(SyncCallsErrorKey).Delete(labels)
		GetGaugeVec(ExternalSecretReconcileDurationKey).Delete(labels)
	}
}

// GetCounterVec returns the counter vec for the given key.
func GetCounterVec(key string) *prometheus.CounterVec {
	return counterVecMetrics[key]
}

// GetGaugeVec returns the gauge vec for the given key.
func GetGaugeVec(key string) *prometheus.GaugeVec {
	return gaugeVecMetrics[key]
}
