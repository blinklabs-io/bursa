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
	"fmt"
	"strings"
)

// agePostQuantumPrefix opens every post-quantum hybrid age recipient.
const agePostQuantumPrefix = "age1pq1"

// ClassicalAgeRecipients returns the entries of recipients that are not
// post-quantum hybrid (age1pq1...) recipients: X25519, SSH, and plugin
// recipients. Each entry is classified line by line, because
// age.ParseRecipients encrypts to every line of a multiline entry. Lines are
// trimmed; blank ones and "#" comments, which age recipient files ignore, are
// skipped.
func ClassicalAgeRecipients(recipients []string) []string {
	var out []string
	for _, entry := range recipients {
		for r := range strings.SplitSeq(entry, "\n") {
			r = strings.TrimSpace(r)
			if r == "" || strings.HasPrefix(r, "#") ||
				strings.HasPrefix(r, agePostQuantumPrefix) {
				continue
			}
			out = append(out, r)
		}
	}
	return out
}

// RequirePostQuantumAgeRecipients returns an error naming age.require_post_quantum
// and each classical recipient in recipients, or nil when every recipient is
// post-quantum hybrid.
func RequirePostQuantumAgeRecipients(recipients []string) error {
	classical := ClassicalAgeRecipients(recipients)
	if len(classical) == 0 {
		return nil
	}
	return fmt.Errorf(
		"age.require_post_quantum (AGE_REQUIRE_POST_QUANTUM) refuses age recipients that are not post-quantum hybrid (age1pq1) recipients: %s",
		strings.Join(classical, ", "),
	)
}
