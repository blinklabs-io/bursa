// Copyright 2026 Blink Labs Software
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package config

import (
	"slices"
	"testing"
)

func TestClassicalAgeRecipients(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{"none", nil, nil},
		{"hybrid", []string{"age1pq1abc"}, nil},
		{"x25519", []string{" age1abc "}, []string{"age1abc"}},
		{"ssh", []string{"ssh-ed25519 AAAA"}, []string{"ssh-ed25519 AAAA"}},
		{"blank", []string{"", "  "}, nil},
		{"comment", []string{"# backup key", "age1pq1abc"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := ClassicalAgeRecipients(tc.in)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("ClassicalAgeRecipients(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
