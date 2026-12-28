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

package kesagent

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/kes"
	"github.com/blinklabs-io/gouroboros/ledger/babbage"
	"github.com/blinklabs-io/gouroboros/ledger/dijkstra"
)

// ErrInvalidHeader is returned when a sign request is not a block header body
// matching the agent's installed key and operational certificate.
var ErrInvalidHeader = errors.New(
	"kesagent: sign request is not a matching Praos header body",
)

// decodeHeaderBody validates the complete unsigned body before either profile
// routing or signing. The Dijkstra decoder validates both extension fields;
// slicing them off would let malformed extensions reach the signing key.
func decodeHeaderBody(msg []byte) (*babbage.BabbageBlockHeaderBody, error) {
	var fields []cbor.RawMessage
	n, err := cbor.Decode(msg, &fields)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidHeader, err)
	}
	if n != len(msg) {
		return nil, fmt.Errorf("%w: %d trailing bytes", ErrInvalidHeader, len(msg)-n)
	}
	switch len(fields) {
	case 10:
		var hb babbage.BabbageBlockHeaderBody
		if _, err := cbor.Decode(msg, &hb); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidHeader, err)
		}
		return &hb, nil
	case 12:
		// The ledger decoder requires the signature slot even before signing.
		// This placeholder is only a decoding envelope; SignHeader signs msg
		// unchanged, never this envelope or a re-encoded prefix.
		header, err := cbor.Encode([]any{
			cbor.RawMessage(msg), make([]byte, kes.CardanoKesSignatureSize),
		})
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidHeader, err)
		}
		var h dijkstra.DijkstraBlockHeader
		if _, err := cbor.Decode(header, &h); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidHeader, err)
		}
		if len(fields[11]) != 1 || fields[11][0] != 0xf6 {
			var announcement []cbor.RawMessage
			if _, err := cbor.Decode(fields[11], &announcement); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrInvalidHeader, err)
			}
			// A scalar uint64 decoder treats null and undefined as zero.
			// Require the unsigned CBOR wire type before the guard is touched.
			if len(announcement) != 2 || len(announcement[1]) == 0 ||
				announcement[1][0]>>5 != 0 {
				return nil, fmt.Errorf("%w: Dijkstra announcement size must be an unsigned integer", ErrInvalidHeader)
			}
		}
		return &h.Body, nil
	default:
		return nil, fmt.Errorf(
			"%w: cbor: expected 10 or 12 header body fields, got %d",
			ErrInvalidHeader, len(fields),
		)
	}
}

// checkHeaderLocked verifies that msg is a Praos or Dijkstra header body for
// the requested KES period whose operational certificate matches the active
// key, and returns its absolute slot. Caller must hold p.mu with p.active set.
func (p *profile) checkHeaderLocked(period uint64, msg []byte) (uint64, error) {
	hb, err := decodeHeaderBody(msg)
	if err != nil {
		return 0, err
	}
	if got := hb.Slot / p.cfg.SlotsPerKESPeriod; got != period {
		return 0, fmt.Errorf(
			"%w: slot %d is in KES period %d, requested %d",
			ErrInvalidHeader,
			hb.Slot,
			got,
			period,
		)
	}
	if !bytes.Equal(hb.IssuerVkey[:], p.cfg.ColdVKey) {
		return 0, fmt.Errorf(
			"%w: issuer key is not this pool's cold key",
			ErrInvalidHeader,
		)
	}
	oc := hb.OpCert
	if !bytes.Equal(oc.HotVkey, p.active.vkey) {
		return 0, fmt.Errorf(
			"%w: operational certificate names a different KES key",
			ErrInvalidHeader,
		)
	}
	if oc.SequenceNumber != p.active.issueNumber ||
		oc.KesPeriod != p.active.startPeriod {
		return 0, fmt.Errorf(
			"%w: operational certificate counter/period do not match the installed one",
			ErrInvalidHeader,
		)
	}
	if !bytes.Equal(oc.Signature, p.active.coldSig) {
		return 0, fmt.Errorf(
			"%w: operational certificate cold signature is not the installed one",
			ErrInvalidHeader,
		)
	}
	return hb.Slot, nil
}
