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

// Package metrics provides utilities for metrics used by controllers.
package metrics

import (
	"maps"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
)

var (
	// NonConditionMetricLabelNames are the label names used for non-conditional metrics.
	NonConditionMetricLabelNames = make([]string, 0)

	// ConditionMetricLabelNames are the label names used for conditional metrics.
	ConditionMetricLabelNames = make([]string, 0)

	// NonConditionMetricLabels holds the actual label values for non-conditional metrics.
	NonConditionMetricLabels = make(map[string]string)

	// ConditionMetricLabels holds the actual label values for conditional metrics.
	ConditionMetricLabels = make(map[string]string)

	extendedMetricLabelsEnabled bool
)

// ExtendedMetricLabelsEnabled reports whether extended Kubernetes standard labels
// were enabled via SetUpLabelNames.
func ExtendedMetricLabelsEnabled() bool {
	return extendedMetricLabelsEnabled
}

// SetUpLabelNames initializes both non-conditional and conditional metric labels and label names.
func SetUpLabelNames(addKubeStandardLabels bool) {
	extendedMetricLabelsEnabled = addKubeStandardLabels
	NonConditionMetricLabelNames = []string{"name", "namespace"}
	ConditionMetricLabelNames = []string{"name", "namespace", "condition", "status"}

	// Figure out what the labels for the metrics are
	if addKubeStandardLabels {
		NonConditionMetricLabelNames = append(
			NonConditionMetricLabelNames,
			"app_kubernetes_io_name", "app_kubernetes_io_instance",
			"app_kubernetes_io_version", "app_kubernetes_io_component",
			"app_kubernetes_io_part_of", "app_kubernetes_io_managed_by",
		)

		ConditionMetricLabelNames = append(
			ConditionMetricLabelNames,
			"app_kubernetes_io_name", "app_kubernetes_io_instance",
			"app_kubernetes_io_version", "app_kubernetes_io_component",
			"app_kubernetes_io_part_of", "app_kubernetes_io_managed_by",
		)
	}

	// Set default values for each label
	for _, k := range NonConditionMetricLabelNames {
		NonConditionMetricLabels[k] = ""
	}

	for _, k := range ConditionMetricLabelNames {
		ConditionMetricLabels[k] = ""
	}
}

func isMetricLabelKeepByte(b byte) bool {
	return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') || ('0' <= b && b <= '9') || b == ' '
}

// cleanLabelKey replaces maximal runs of bytes outside [a-zA-Z0-9 ] with a single "_",
// matching regexp `[^a-zA-Z0-9 ]+` without regex overhead or allocations on clean keys.
func cleanLabelKey(k string) string {
	needsClean := false
	prevUnderscore := false
	for i := 0; i < len(k); i++ {
		b := k[i]
		if isMetricLabelKeepByte(b) {
			prevUnderscore = false
			continue
		}
		if b == '_' && !prevUnderscore {
			prevUnderscore = true
			continue
		}
		needsClean = true
		break
	}
	if !needsClean {
		return k
	}

	var sb strings.Builder
	sb.Grow(len(k))
	inRun := false
	for i := 0; i < len(k); i++ {
		b := k[i]
		if isMetricLabelKeepByte(b) {
			sb.WriteByte(b)
			inRun = false
		} else if !inRun {
			sb.WriteByte('_')
			inRun = true
		}
	}
	return sb.String()
}

// RefineLabels refines the given Prometheus Labels with values from a map `newLabels`
// Only overwrite a value if the corresponding key is present in the
// Prometheus' Labels already to avoid adding label names which are
// not defined in a metric's description. Note that non-alphanumeric
// characters from keys of `newLabels` are replaced by an underscore
// because Prometheus does not accept non-alphanumeric, non-underscore
// characters in label names.
func RefineLabels(promLabels prometheus.Labels, newLabels map[string]string) prometheus.Labels {
	refinement := make(prometheus.Labels, len(promLabels))
	maps.Copy(refinement, promLabels)

	if len(newLabels) == 0 {
		return refinement
	}

	for k, v := range newLabels {
		cleanKey := cleanLabelKey(k)
		if _, ok := refinement[cleanKey]; ok {
			refinement[cleanKey] = v
		}
	}

	return refinement
}

// RefineNonConditionMetricLabels refines the non-conditional metric labels with the given labels.
func RefineNonConditionMetricLabels(labels map[string]string) prometheus.Labels {
	if !extendedMetricLabelsEnabled && len(NonConditionMetricLabels) == 2 && len(labels) == 2 {
		name, okName := labels["name"]
		ns, okNS := labels["namespace"]
		if okName && okNS {
			return prometheus.Labels{
				"name":      name,
				"namespace": ns,
			}
		}
	}
	return RefineLabels(NonConditionMetricLabels, labels)
}

// RefineConditionMetricLabels refines the conditional metric labels with the given labels.
func RefineConditionMetricLabels(labels map[string]string) prometheus.Labels {
	return RefineLabels(ConditionMetricLabels, labels)
}

// ConditionLabelValues builds the ordered label value slice for a condition metric
// matching ConditionMetricLabelNames, reusing dst when it has sufficient capacity.
func ConditionLabelValues(dst []string, name, namespace, condition, status string, objLabels map[string]string) []string {
	names := ConditionMetricLabelNames
	var out []string
	if cap(dst) >= len(names) {
		out = dst[:len(names)]
	} else {
		out = make([]string, len(names))
	}
	for i := range out {
		out[i] = ""
	}

	if !extendedMetricLabelsEnabled && len(names) == 4 &&
		names[0] == "name" && names[1] == "namespace" && names[2] == "condition" && names[3] == "status" {
		out[0] = name
		out[1] = namespace
		out[2] = condition
		out[3] = status
		if len(objLabels) > 0 {
			if v, ok := objLabels["name"]; ok {
				out[0] = v
			}
			if v, ok := objLabels["namespace"]; ok {
				out[1] = v
			}
		}
		return out
	}

	for i, n := range names {
		switch n {
		case "name":
			out[i] = name
		case "namespace":
			out[i] = namespace
		case "condition":
			out[i] = condition
		case "status":
			out[i] = status
		}
	}
	if len(objLabels) > 0 {
		for k, v := range objLabels {
			cleanKey := cleanLabelKey(k)
			if cleanKey == "condition" || cleanKey == "status" {
				continue
			}
			for i, n := range names {
				if n == cleanKey {
					out[i] = v
					break
				}
			}
		}
	}
	return out
}
