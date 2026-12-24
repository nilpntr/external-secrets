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

package template

import (
	"bytes"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	tpl "text/template"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	esapi "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/runtime/template/v2/sprig"
)

func setDelims(t *testing.T, left, right string) {
	t.Helper()
	oldLeft, oldRight := leftDelim, rightDelim
	leftDelim, rightDelim = left, right
	t.Cleanup(func() { leftDelim, rightDelim = oldLeft, oldRight })
}

// renderFullMap renders the way execute did before FuncsFor and the literal path existed.
func renderFullMap(k, val string, data map[string]string) ([]byte, error) {
	t, err := tpl.New(k).Option("missingkey=error").Funcs(tplFuncs).Delims(leftDelim, rightDelim).Parse(val)
	if err != nil {
		return nil, fmt.Errorf(errParse, k, err)
	}
	result, err := ExecuteTemplate(t, data)
	if err != nil {
		return nil, fmt.Errorf(errExecute, k, err)
	}
	return result, nil
}

func TestFuncsFor(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		want       []string
	}{
		{"empty", "", nil},
		{"no function", "{{ .value }}", nil},
		{"builtin only", `{{ printf "%s" .value | len }}`, nil},
		{"unknown function", "{{ nosuchfunc .value }}", nil},
		{"pipes without spaces", "{{.value|upper|b64enc}}", []string{"b64enc", "upper"}},
		{"nested call", "{{ (trim(lower .value)) }}", []string{"lower", "trim"}},
		{"define block", `{{ define "x" }}{{ upper . }}{{ end }}{{ template "x" .value }}`, []string{"upper"}},
		{"overridden builtin", "{{ slice (list 1 2 3) 1 }}", []string{"list", "slice"}},
		{"names with digits and underscore", "{{ add1f 1 }}{{ date_in_zone }}{{ sha256sum .a }}", []string{"add1f", "date_in_zone", "sha256sum"}},
		{"trim markers", "a {{- upper .value -}} b", []string{"upper"}},
		{"whole names only", "{{ .uppercase }}{{ .my_upper }}", nil},
		{"non-ASCII neighbors", "é{{ upper .a }}é", []string{"upper"}},
		{"whole text is a name", "upper", []string{"upper"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := FuncsFor(tc.text)
			if tc.want == nil {
				require.Nil(t, got)
				return
			}
			require.Equal(t, tc.want, slices.Sorted(maps.Keys(got)))
		})
	}
}

func TestFuncsForFindsEveryFunction(t *testing.T) {
	for name, fn := range tplFuncs {
		got := FuncsFor("{{ .value|" + name + "}}")
		require.Len(t, got, 1, name)
		require.Equal(t, reflect.ValueOf(fn).Pointer(), reflect.ValueOf(got[name]).Pointer(), name)
	}
}

// Execute shares one map[string]string between templates, so no function may accept it for writing.
func TestNoFunctionTakesTheDataMap(t *testing.T) {
	for name, fn := range tplFuncs {
		typ := reflect.TypeOf(fn)
		for in := range typ.Ins() {
			require.NotEqual(t, reflect.TypeFor[map[string]string](), in, name)
		}
	}
}

func TestExecuteMatchesFullFuncMap(t *testing.T) {
	data := map[string]string{"value": "Hello", "empty": ""}
	defaults := [2]string{"{{", "}}"}
	custom := [2]string{"<<", ">>"}
	wordy := [2]string{"TPL", "END"}
	for _, tc := range []struct {
		name, text string
		delims     [2]string
	}{
		{"empty", "", defaults},
		{"literal", "plain", defaults},
		{"whitespace literal", " \n\t", defaults},
		{"literal with right delimiter", "a }} b", defaults},
		{"literal with single brace", `{"a": "b"}`, defaults},
		{"literal with invalid UTF-8", "a\xff\x00b", defaults},
		{"empty result", "{{ .empty }}", defaults},
		{"comment only", "{{/* upper */}}", defaults},
		{"pipe", "{{ .value | upper | b64enc }}", defaults},
		{"define", `{{ define "x" }}{{ upper . }}{{ end }}{{ template "x" .value }}`, defaults},
		{"overridden builtin", "{{ slice (list 1 2 3) 1 }}", defaults},
		{"break and continue", "{{ range until 5 }}{{ if eq . 1 }}{{ continue }}{{ end }}{{ if eq . 3 }}{{ break }}{{ end }}{{ . }}{{ end }}", defaults},
		{"unknown function", "{{ nosuchfunc .value }}", defaults},
		{"unknown non-ASCII function", "{{ éupper .value }}", defaults},
		{"unclosed action", "{{ .value", defaults},
		{"missing key", "{{ .missing }}", defaults},
		{"function error", `{{ repeat 35000000 "x" }}`, defaults},
		{"wrong argument type", "{{ set . `a` `b` }}", defaults},
		{"custom delimiters", "{{ no }} << .value | lower >>", custom},
		{"custom delimiters, default ones are literal", "{{ nosuchfunc }}", custom},
		{"delimiter ending in a letter", "a TPLupper .value END b", wordy},
		{"delimiter ending in a letter, literal", "upper", wordy},
		{"empty delimiters mean the defaults", "{{ .value | upper }}", [2]string{}},
		{"empty delimiters, literal", "plain", [2]string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setDelims(t, tc.delims[0], tc.delims[1])
			want, wantErr := renderFullMap("key", tc.text, data)
			got, gotErr := execute("key", tc.text, data)
			if wantErr != nil {
				require.EqualError(t, gotErr, wantErr.Error())
			} else {
				require.NoError(t, gotErr)
			}
			require.Equal(t, want == nil, got == nil)
			require.True(t, bytes.Equal(want, got), "want %q, got %q", want, got)
		})
	}
}

func TestLiteralOutputLimit(t *testing.T) {
	for _, size := range []int{sprig.MaxGeneratedBytes, sprig.MaxGeneratedBytes + 1} {
		text := strings.Repeat("x", size)
		want, wantErr := renderFullMap("key", text, nil)
		got, gotErr := execute("key", text, nil)
		require.True(t, bytes.Equal(want, got))
		if size <= sprig.MaxGeneratedBytes {
			require.NoError(t, gotErr)
			require.Len(t, got, size)
			continue
		}
		require.ErrorContains(t, gotErr, "template output exceeds")
		require.EqualError(t, gotErr, wantErr.Error())
	}
}

func TestLiteralStillDecodesAndParses(t *testing.T) {
	secret := &corev1.Secret{}
	require.NoError(t, Execute(map[string][]byte{"a": []byte("YmFy")}, nil,
		esapi.TemplateScopeValues, esapi.TemplateTargetData, secret, esapi.ExternalSecretDecodeBase64))
	require.NoError(t, Execute(map[string][]byte{"x": []byte("b: YmF6\nc: cXV4\n")}, nil,
		esapi.TemplateScopeKeysAndValues, esapi.TemplateTargetData, secret, esapi.ExternalSecretDecodeBase64))
	require.Equal(t, map[string][]byte{"a": []byte("bar"), "b": []byte("baz"), "c": []byte("qux")}, secret.Data)

	require.Error(t, Execute(map[string][]byte{"a": []byte("not base64!")}, nil,
		esapi.TemplateScopeValues, esapi.TemplateTargetData, secret, esapi.ExternalSecretDecodeBase64))
	require.Error(t, Execute(map[string][]byte{"x": []byte("just a string")}, nil,
		esapi.TemplateScopeKeysAndValues, esapi.TemplateTargetData, secret, esapi.ExternalSecretDecodeNone))
}

func TestLiteralResultDoesNotAliasTemplate(t *testing.T) {
	in := map[string][]byte{"a": []byte("literal")}
	secret := &corev1.Secret{}
	require.NoError(t, Execute(in, nil, esapi.TemplateScopeValues, esapi.TemplateTargetData, secret, esapi.ExternalSecretDecodeNone))
	secret.Data["a"][0] = 'X'
	require.Equal(t, "literal", string(in["a"]))
}

// secretDataViaUnstructured sets a data key the way applyToTarget did before it wrote to Secrets directly.
func secretDataViaUnstructured(t *testing.T, s *corev1.Secret, k string, val []byte) {
	t.Helper()
	m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(s)
	require.NoError(t, err)
	if _, ok := m["data"]; !ok {
		m["data"] = map[string]any{}
	}
	m["data"].(map[string]any)[k] = val
	require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(m, s))
	if s.Labels == nil {
		s.Labels = map[string]string{}
	}
	if s.Annotations == nil {
		s.Annotations = map[string]string{}
	}
}

func TestSecretDataMatchesUnstructuredRoundTrip(t *testing.T) {
	yes := true
	created := metav1.NewTime(time.Unix(1700000000, 0))
	for name, base := range map[string]*corev1.Secret{
		"zero secret": {},
		"empty maps":  {ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{}, Annotations: map[string]string{}}, Data: map[string][]byte{}},
		"populated": {
			TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
			ObjectMeta: metav1.ObjectMeta{
				Name: "s", Namespace: "ns", UID: "uid", ResourceVersion: "7", CreationTimestamp: created,
				Labels: map[string]string{"l": "1"}, Annotations: map[string]string{"a": "1"},
				Finalizers:      []string{"f"},
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "v1", Kind: "K", Name: "o", UID: "u", Controller: &yes}},
				ManagedFields:   []metav1.ManagedFieldsEntry{{Manager: "m", FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:data":{}}`)}}},
			},
			Data:       map[string][]byte{"key": []byte("old"), "kept": {0xff, 0x00}, "nil": nil, "empty": {}},
			StringData: map[string]string{"sd": "x"},
			Immutable:  &yes,
			Type:       corev1.SecretTypeOpaque,
		},
	} {
		for valName, val := range map[string][]byte{"text": []byte("new"), "binary": {0xff, 0x00, 0xfe}, "empty": {}, "nil": nil} {
			t.Run(name+"/"+valName, func(t *testing.T) {
				want, got := base.DeepCopy(), base.DeepCopy()
				secretDataViaUnstructured(t, want, "key", val)
				require.NoError(t, applyToTarget("key", val, esapi.TemplateTargetData, got))
				require.Equal(t, want, got)
			})
		}
	}
}

func TestExecuteConcurrent(t *testing.T) {
	templates := map[string][]byte{
		"literal": []byte("plain"),
		"piped":   []byte("{{ .value | upper | b64enc }}"),
		"define":  []byte(`{{ define "x" }}{{ lower . }}{{ end }}{{ template "x" .value }}`),
		"raw":     []byte("{{ .value }}"),
	}
	data := map[string][]byte{"value": []byte("Hello")}
	want := map[string][]byte{
		"literal": []byte("plain"), "piped": []byte("SEVMTE8="), "define": []byte("hello"), "raw": []byte("Hello"),
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 50 {
				secret := &corev1.Secret{}
				err := Execute(templates, data, esapi.TemplateScopeValues, esapi.TemplateTargetData, secret, esapi.ExternalSecretDecodeNone)
				assert.NoError(t, err)
				assert.Equal(t, want, secret.Data)
			}
		})
	}
	wg.Wait()
}
