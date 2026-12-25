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

package controller

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLowVolumeConcurrency(t *testing.T) {
	for concurrent, want := range map[int]int{-1: 1, 0: 1, 1: 1, 3: 3, 4: 4, 5: 4, 100: 4} {
		require.Equal(t, want, lowVolumeConcurrency(concurrent), "--concurrent=%d", concurrent)
	}
}

func TestDefaultStalenessFlagsOptIn(t *testing.T) {
	statusFlag := rootCmd.Flags().Lookup("status-refresh-flush-interval")
	require.NotNil(t, statusFlag)
	require.Equal(t, "0s", statusFlag.DefValue)

	coalesceFlag := rootCmd.Flags().Lookup("provider-coalesce-ttl")
	require.NotNil(t, coalesceFlag)
	require.Equal(t, "0s", coalesceFlag.DefValue)
}
