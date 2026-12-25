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

package esutils

import (
	"crypto/sha3"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

// referenceObjectHash is the definition ObjectHash must match: its hashes are stored on live Secrets.
func referenceObjectHash(object any) string {
	textualVersion := fmt.Sprintf("%+v", object)
	return fmt.Sprintf("%x", sha3.Sum224([]byte(textualVersion)))
}

func TestObjectHashMatchesReference(t *testing.T) {
	allBytes := make([]byte, 256)
	for i := range allBytes {
		allBytes[i] = byte(i)
	}
	type namedMap map[string][]byte
	type nested struct {
		annotations map[string]string
		data        map[string][]byte
	}

	tests := map[string]any{
		"nil interface":          nil,
		"nil map":                map[string][]byte(nil),
		"empty map":              map[string][]byte{},
		"nil value":              map[string][]byte{"a": nil},
		"empty value":            map[string][]byte{"a": {}},
		"empty key":              map[string][]byte{"": []byte("x")},
		"empty key and value":    map[string][]byte{"": nil},
		"nil among values":       map[string][]byte{"a": {1}, "b": nil, "c": {}, "d": {2, 3}},
		"all bytes":              map[string][]byte{"bin": allBytes},
		"unsorted keys":          map[string][]byte{"b": {1}, "a": {2}, "B": {3}, "a.b": {4}, "a-b": {5}, "ab": {6}},
		"unusual keys":           map[string][]byte{"a b": {1}, "%s%+v": {2}, "]:[": {3}, "\xff\xfe": {4}, "é😀": {5}},
		"long key":               map[string][]byte{strings.Repeat("k", 5000): {1}, "z": {2}},
		"named map type":         namedMap{"b": {1, 2}, "a": nil},
		"pointer to map":         &map[string][]byte{"a": {1}},
		"map of strings":         map[string]string{"b": "1", "a": ""},
		"unstructured":           map[string]any{"b": map[string]any{"c": []any{int64(1), "x", nil, 1.5}}, "a": true},
		"struct with unexported": nested{annotations: map[string]string{"a": "b"}, data: map[string][]byte{"x": {7}}},
		"string with verbs":      "%d %s %+v",
		"bytes":                  []byte("abc"),
		"large text":             strings.Repeat("x", 100_000),
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			if got, want := ObjectHash(input), referenceObjectHash(input); got != want {
				t.Errorf("ObjectHash() = %s, want %s", got, want)
			}
		})
	}

	// every value length around the internal buffer size, with one, two and three digit bytes.
	for _, b := range []byte{0, 42, 255} {
		for n := range 1100 {
			value := make([]byte, n)
			for i := range value {
				value[i] = b
			}
			m := map[string][]byte{"k": value, "z": {b}}
			if ObjectHash(m) != referenceObjectHash(m) {
				t.Fatalf("hash differs for %d bytes of value %d", n, b)
			}
		}
	}
	for n := range 2100 {
		m := map[string][]byte{strings.Repeat("k", n): {1, 2}, "z": nil}
		if ObjectHash(m) != referenceObjectHash(m) {
			t.Fatalf("hash differs for a key of %d bytes", n)
		}
	}
}

func TestObjectHashMatchesReferenceRandomized(t *testing.T) {
	seed := rand.Uint64()
	rng := rand.New(rand.NewPCG(seed, 0))
	randomBytes := func(limit int) []byte {
		b := make([]byte, rng.IntN(limit+1))
		for i := range b {
			b[i] = byte(rng.UintN(256))
		}
		return b
	}

	for i := range 5000 {
		m := make(map[string][]byte)
		for range rng.IntN(12) {
			// short keys collide in their prefixes, which exercises the sorting.
			key := string(randomBytes(4))
			switch rng.IntN(10) {
			case 0:
				m[key] = nil
			case 1:
				m[key] = randomBytes(5000)
			default:
				m[key] = randomBytes(64)
			}
		}
		if got, want := ObjectHash(m), referenceObjectHash(m); got != want {
			t.Fatalf("seed %d, map %d: ObjectHash() = %s, want %s for %v", seed, i, got, want, m)
		}
	}
}

func BenchmarkObjectHash(b *testing.B) {
	data := make(map[string][]byte)
	for i := range 10 {
		value := make([]byte, 1024)
		for j := range value {
			value[j] = byte(i + j)
		}
		data[fmt.Sprintf("key-%d", i)] = value
	}
	b.Run("streaming", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			ObjectHash(data)
		}
	})
	b.Run("reference", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			referenceObjectHash(data)
		}
	})
}
