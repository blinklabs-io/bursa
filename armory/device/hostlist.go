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

package device

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// parseHostEntries parses a legacy or scoped host key list.
func parseHostEntries(b []byte) ([]hostEntry, error) {
	zero := make([]byte, ed25519.PublicKeySize)
	size := ed25519.PublicKeySize

	if len(b) == hostListSize {
		size = hostEntrySize
	}

	var entries []hostEntry

	for i := 0; i < len(b); i += size {
		k := b[i : i+ed25519.PublicKeySize]
		e := hostEntry{key: bytes.Clone(k), kind: scopeLegacy}

		// the scope kind is checked in every slot, used or not, so a list in
		// an unknown format is refused
		if size == hostEntrySize {
			meta := b[i+ed25519.PublicKeySize : i+size]
			if meta[0] != scopeLegacy && meta[0] != scopeImage {
				return nil, fmt.Errorf("unknown scope %d", meta[0])
			}

			e.kind, e.network = meta[0], meta[1]
			copy(e.chain[:], meta[2:])
		}

		if bytes.Equal(k, zero) {
			continue
		}

		entries = append(entries, e)
	}

	return entries, nil
}

// parseHostSlots parses a list of versioned slots. Every slot is checked,
// used or not, so a list in an unknown format is refused.
func parseHostSlots(b []byte) ([]hostEntry, error) {
	var entries []hostEntry

	for i := 0; i < len(b); i += hostSlotSize {
		slot := b[i : i+hostSlotSize]
		if slot[0] != hostSlotVersion {
			return nil, fmt.Errorf("unknown slot version %d", slot[0])
		}

		alg, kind := slot[1], slot[2]
		if kind != scopeLegacy && kind != scopeImage {
			return nil, fmt.Errorf("unknown scope %d", kind)
		}

		area := slot[hostSlotMetaSize:]

		var size int

		switch alg {
		case hostAlgNone:
		case hostAlgEd25519:
			size = ed25519.PublicKeySize
		case hostAlgMLDSA65:
			size = mldsa65.PublicKeySize
		default:
			return nil, fmt.Errorf("unknown key algorithm %d", alg)
		}

		if !isZeroBytes(area[size:]) {
			return nil, errors.New("slot key padding is not zero")
		}

		if alg == hostAlgNone {
			continue
		}

		if err := validHostKey(area[:size]); err != nil {
			return nil, err
		}

		e := hostEntry{
			key:     bytes.Clone(area[:size]),
			kind:    kind,
			network: slot[3],
		}
		copy(e.chain[:], slot[4:hostSlotMetaSize])
		entries = append(entries, e)
	}

	return entries, nil
}

// encodeHostList returns the stored form of entries: versioned slots when a
// key is not Ed25519, scoped slots otherwise.
func encodeHostList(entries []hostEntry) []byte {
	if !slices.ContainsFunc(entries, func(e hostEntry) bool {
		return len(e.key) != ed25519.PublicKeySize
	}) {
		b := make([]byte, hostListSize)

		for i, e := range entries {
			slot := b[i*hostEntrySize:]
			copy(slot, e.key)
			slot[ed25519.PublicKeySize], slot[ed25519.PublicKeySize+1] = e.kind, e.network
			copy(slot[ed25519.PublicKeySize+2:], e.chain[:])
		}

		return b
	}

	b := make([]byte, hostSlotListSize)

	for i := range maxHostKeys {
		slot := b[i*hostSlotSize : (i+1)*hostSlotSize]
		slot[0] = hostSlotVersion

		if i >= len(entries) {
			continue
		}

		e := entries[i]
		slot[1], slot[2], slot[3] = hostKeyAlg(e.key), e.kind, e.network
		copy(slot[4:], e.chain[:])
		copy(slot[hostSlotMetaSize:], e.key)
	}

	return b
}

func isZeroBytes(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}

	return true
}
