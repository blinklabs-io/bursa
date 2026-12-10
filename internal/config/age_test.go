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
	"strings"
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
		{
			"multiline hybrid first",
			[]string{"age1pq1abc\nage1classical"},
			[]string{"age1classical"},
		},
		{
			"multiline crlf",
			[]string{"# note\r\nage1pq1abc\r\n ssh-ed25519 AAAA\r\n"},
			[]string{"ssh-ed25519 AAAA"},
		},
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

func TestRequirePostQuantumAgeRecipients(t *testing.T) {
	t.Parallel()
	if err := RequirePostQuantumAgeRecipients(
		[]string{"# note", "age1pq1abc", ""},
	); err != nil {
		t.Fatalf("hybrid-only recipients refused: %v", err)
	}
	err := RequirePostQuantumAgeRecipients([]string{"age1pq1abc", "age1classical"})
	if err == nil {
		t.Fatal("classical recipient accepted")
	}
	for _, want := range []string{"age.require_post_quantum", "age1classical"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not contain %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "age1pq1abc") {
		t.Fatalf("error %q names the hybrid recipient", err)
	}
}
