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

package metrics

import (
	"maps"
	"math"
	"slices"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

type conditionSeriesEntry struct {
	lvs    []string
	labels prometheus.Labels
	value  float64
}

// conditionIndex records, per resource, the label values and last-set values of
// the series published to one status condition gauge, grouped by condition and
// status. It lets stale series be removed with an exact DeleteLabelValues instead
// of scanning the gauge with DeletePartialMatch, and lets unchanged series skip
// redundant Prometheus gauge lookups. A gauge is only written through
// SetConditionSeries, ReplaceConditionSeries, DeleteConditionSeries and
// RemoveResourceMetrics, so the two stay in sync.
type conditionIndex struct {
	mu      sync.Mutex
	entries map[resourceKey]map[conditionKey][]conditionSeriesEntry
}

type resourceKey struct{ namespace, name string }

type conditionKey struct{ condition, status string }

// condIndexes holds the index of each gauge. Each gauge has its own index and
// lock: a controller only writes the gauge of its kind, so the kinds do not
// wait for each other.
var condIndexes sync.Map // *prometheus.GaugeVec -> *conditionIndex

// indexOf returns the index of g. It is created on first use, so a new gauge
// starts with an empty index.
func indexOf(g *prometheus.GaugeVec) *conditionIndex {
	if idx, ok := condIndexes.Load(g); ok {
		return idx.(*conditionIndex)
	}
	idx, _ := condIndexes.LoadOrStore(g, &conditionIndex{entries: map[resourceKey]map[conditionKey][]conditionSeriesEntry{}})
	return idx.(*conditionIndex)
}

// labelValues returns the values of labels in the gauge's label order if labels
// matches ConditionMetricLabelNames; otherwise it returns nil so callers fall back
// to map-based prometheus.Labels (used by gauges with different label schemas or
// tests that do not initialize ConditionMetricLabelNames).
func labelValues(labels prometheus.Labels) []string {
	names := ConditionMetricLabelNames
	if len(names) == 0 || len(names) != len(labels) {
		return nil
	}
	lvs := make([]string, len(names))
	for i, n := range names {
		v, ok := labels[n]
		if !ok {
			return nil
		}
		lvs[i] = v
	}
	return lvs
}

// SetConditionSeries sets a series and records it in the index. The gauge is
// written under the index lock so a concurrent delete cannot run between the
// write and the record. If the exact series is already recorded with the same
// value, the Prometheus gauge update is skipped.
func SetConditionSeries(g *prometheus.GaugeVec, labels prometheus.Labels, value float64) {
	rk := resourceKey{namespace: labels["namespace"], name: labels["name"]}
	ck := conditionKey{condition: labels["condition"], status: labels["status"]}
	if lvs := labelValues(labels); lvs != nil {
		setConditionSeriesLocked(g, rk, ck, lvs, value, false)
		return
	}
	setConditionSeriesLabelsLocked(g, rk, ck, labels, value)
}

func setConditionSeriesLabelsLocked(g *prometheus.GaugeVec, rk resourceKey, ck conditionKey, labels prometheus.Labels, value float64) {
	idx := indexOf(g)
	idx.mu.Lock()
	defer idx.mu.Unlock()

	byCond := idx.entries[rk]
	if byCond != nil {
		entries := byCond[ck]
		for i := range entries {
			if entries[i].labels != nil && maps.Equal(entries[i].labels, labels) {
				if entries[i].value == value && !math.IsNaN(value) {
					return
				}
				g.With(labels).Set(value)
				entries[i].value = value
				return
			}
		}
	}

	g.With(labels).Set(value)
	if byCond == nil {
		byCond = map[conditionKey][]conditionSeriesEntry{}
		idx.entries[rk] = byCond
	}
	byCond[ck] = append(byCond[ck], conditionSeriesEntry{
		labels: maps.Clone(labels),
		value:  value,
	})
}

// SetConditionSeriesValues sets a series using pre-ordered label values (matching
// ConditionMetricLabelNames), skipping the Prometheus update if unchanged.
func SetConditionSeriesValues(g *prometheus.GaugeVec, namespace, name, condition, status string, lvs []string, value float64) {
	rk := resourceKey{namespace: namespace, name: name}
	ck := conditionKey{condition: condition, status: status}
	setConditionSeriesLocked(g, rk, ck, lvs, value, true)
}

func setConditionSeriesLocked(g *prometheus.GaugeVec, rk resourceKey, ck conditionKey, lvs []string, value float64, cloneOnInsert bool) {
	idx := indexOf(g)
	idx.mu.Lock()
	defer idx.mu.Unlock()

	byCond := idx.entries[rk]
	if byCond != nil {
		entries := byCond[ck]
		for i := range entries {
			if slices.Equal(entries[i].lvs, lvs) {
				if entries[i].value == value && !math.IsNaN(value) {
					return
				}
				g.WithLabelValues(lvs...).Set(value)
				entries[i].value = value
				return
			}
		}
	}

	g.WithLabelValues(lvs...).Set(value)
	if byCond == nil {
		byCond = map[conditionKey][]conditionSeriesEntry{}
		idx.entries[rk] = byCond
	}
	storedLvs := lvs
	if cloneOnInsert {
		storedLvs = slices.Clone(lvs)
	}
	byCond[ck] = append(byCond[ck], conditionSeriesEntry{
		lvs:   storedLvs,
		value: value,
	})
}

// ReplaceConditionSeriesValues ensures that (namespace, name, condition, status)
// has exactly one series with label values lvs and gauge value value, deleting
// any other series for that (resource, condition, status). When it is already the
// sole recorded series with the same value, it is a no-op.
func ReplaceConditionSeriesValues(g *prometheus.GaugeVec, namespace, name, condition, status string, lvs []string, value float64) {
	rk := resourceKey{namespace: namespace, name: name}
	ck := conditionKey{condition: condition, status: status}

	idx := indexOf(g)
	idx.mu.Lock()
	defer idx.mu.Unlock()

	byCond := idx.entries[rk]
	if byCond != nil {
		entries := byCond[ck]
		if len(entries) == 1 && slices.Equal(entries[0].lvs, lvs) {
			if entries[0].value == value && !math.IsNaN(value) {
				return
			}
			g.WithLabelValues(lvs...).Set(value)
			entries[0].value = value
			return
		}
		foundSame := false
		sameValue := false
		for _, entry := range entries {
			if slices.Equal(entry.lvs, lvs) {
				foundSame = true
				sameValue = entry.value == value && !math.IsNaN(value)
				continue
			}
			g.DeleteLabelValues(entry.lvs...)
		}
		if !foundSame || !sameValue {
			g.WithLabelValues(lvs...).Set(value)
		}
		byCond[ck] = []conditionSeriesEntry{{
			lvs:   slices.Clone(lvs),
			value: value,
		}}
		return
	}

	g.WithLabelValues(lvs...).Set(value)
	byCond = map[conditionKey][]conditionSeriesEntry{
		ck: {{
			lvs:   slices.Clone(lvs),
			value: value,
		}},
	}
	idx.entries[rk] = byCond
}

// DeleteConditionSeries removes every series of the resource with the
// condition and status in baseLabels, whatever its other labels are, as
// DeletePartialMatch(baseLabels) did.
func DeleteConditionSeries(g *prometheus.GaugeVec, baseLabels prometheus.Labels) {
	DeleteConditionSeriesKey(g, baseLabels["namespace"], baseLabels["name"], baseLabels["condition"], baseLabels["status"])
}

// DeleteConditionSeriesKey removes every series of the resource with the given
// namespace, name, condition, and status.
func DeleteConditionSeriesKey(g *prometheus.GaugeVec, namespace, name, condition, status string) {
	rk := resourceKey{namespace: namespace, name: name}
	ck := conditionKey{condition: condition, status: status}

	idx := indexOf(g)
	idx.mu.Lock()
	defer idx.mu.Unlock()
	byCond := idx.entries[rk]
	entries, ok := byCond[ck]
	if !ok {
		return
	}
	for _, entry := range entries {
		if entry.labels != nil {
			g.Delete(entry.labels)
		} else {
			g.DeleteLabelValues(entry.lvs...)
		}
	}
	delete(byCond, ck)
	if len(byCond) == 0 {
		delete(idx.entries, rk)
	}
}

// RemoveResourceMetrics removes every series of a resource from its status
// condition and reconcile duration gauges, as DeletePartialMatch on its name
// and namespace did.
func RemoveResourceMetrics(condition, reconcileDuration *prometheus.GaugeVec, namespace, name string) {
	rk := resourceKey{namespace: namespace, name: name}

	idx := indexOf(condition)
	idx.mu.Lock()
	for _, series := range idx.entries[rk] {
		for _, entry := range series {
			if entry.labels != nil {
				condition.Delete(entry.labels)
			} else {
				condition.DeleteLabelValues(entry.lvs...)
			}
		}
	}
	delete(idx.entries, rk)
	idx.mu.Unlock()

	// The reconcile duration is only set with the name and the namespace of the
	// resource, so this is its only series.
	reconcileDuration.Delete(RefineNonConditionMetricLabels(map[string]string{"name": name, "namespace": namespace}))
}
