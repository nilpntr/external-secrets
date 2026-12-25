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
	"regexp"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestCleanLabelKeyMatchesRegex(t *testing.T) {
	re := regexp.MustCompile(`[^a-zA-Z0-9 ]+`)
	inputs := []string{
		"",
		"name",
		"namespace",
		"label_1",
		"label__1",
		"label@1",
		"label@@1",
		"app.kubernetes.io/name",
		"app.kubernetes.io/part-of",
		"with spaces here",
		"---leading-and-trailing---",
		"unicode-é-日本語-key",
		"__a.b/c__d__",
	}
	for _, in := range inputs {
		want := re.ReplaceAllString(in, "_")
		got := cleanLabelKey(in)
		if got != want {
			t.Errorf("cleanLabelKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSetConditionSeriesNoOpAndDeletionParity(t *testing.T) {
	setUpLabels(t, false)
	g := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "test_cond_noop"}, ConditionMetricLabelNames)

	labels := RefineConditionMetricLabels(map[string]string{
		"name":      "es-1",
		"namespace": "default",
		"condition": "Ready",
		"status":    "True",
	})

	// Initial set creates series with value 1.
	SetConditionSeries(g, labels, 1)
	if v := testutil.ToFloat64(g.With(labels)); v != 1 {
		t.Fatalf("got %v, want 1", v)
	}

	// Repeating identical (labels, value) is a no-op and preserves gauge value.
	SetConditionSeries(g, labels, 1)
	if v := testutil.ToFloat64(g.With(labels)); v != 1 {
		t.Fatalf("after no-op set got %v, want 1", v)
	}

	// Changing value updates the gauge.
	SetConditionSeries(g, labels, 0)
	if v := testutil.ToFloat64(g.With(labels)); v != 0 {
		t.Fatalf("after value update got %v, want 0", v)
	}

	// Deleting removes series; setting again with the same value re-creates it.
	DeleteConditionSeriesKey(g, "default", "es-1", "Ready", "True")
	if n := testutil.CollectAndCount(g); n != 0 {
		t.Fatalf("expected 0 series after delete, got %d", n)
	}
	SetConditionSeries(g, labels, 0)
	if n := testutil.CollectAndCount(g); n != 1 {
		t.Fatalf("expected 1 series after re-creating deleted series, got %d", n)
	}
	if v := testutil.ToFloat64(g.With(labels)); v != 0 {
		t.Fatalf("after re-create got %v, want 0", v)
	}
	assertIndexMatchesGauge(t, g)
}

func TestReplaceConditionSeriesValues(t *testing.T) {
	setUpLabels(t, true)
	g := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "test_replace_cond"}, ConditionMetricLabelNames)

	var buf [16]string
	lvs1 := ConditionLabelValues(buf[:0], "es-1", "default", "Ready", "False", map[string]string{
		"app.kubernetes.io/version": "1.0",
	})
	ReplaceConditionSeriesValues(g, "default", "es-1", "Ready", "False", lvs1, 0)
	// No-op repeat.
	ReplaceConditionSeriesValues(g, "default", "es-1", "Ready", "False", lvs1, 0)
	if n := testutil.CollectAndCount(g); n != 1 {
		t.Fatalf("expected 1 series, got %d", n)
	}

	// Label change replaces old series with new one.
	lvs2 := ConditionLabelValues(buf[:0], "es-1", "default", "Ready", "False", map[string]string{
		"app.kubernetes.io/version": "2.0",
	})
	ReplaceConditionSeriesValues(g, "default", "es-1", "Ready", "False", lvs2, 0)
	if n := testutil.CollectAndCount(g); n != 1 {
		t.Fatalf("expected 1 series after replacement, got %d", n)
	}
	if v := testutil.ToFloat64(g.WithLabelValues(lvs2...)); v != 0 {
		t.Fatalf("got %v, want 0", v)
	}
	assertIndexMatchesGauge(t, g)
}
