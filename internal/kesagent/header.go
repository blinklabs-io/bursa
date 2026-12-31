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
	// A header body is never tagged. The element decode below skips tags, so
	// a tagged body would bypass the count check and be signed as given.
	if len(msg) > 0 && msg[0]>>5 == 6 {
		return nil, fmt.Errorf(
			"%w: cbor: header body must not be tagged", ErrInvalidHeader,
		)
	}
	// The sign request is unauthenticated until routed, so refuse a wrong
	// field count before decoding materializes one element per array item.
	// Scan only the bytes a valid body can occupy: a larger body is refused
	// by the length bound below, and a truncated item fails the scan.
	scan := msg[:min(len(msg), maxHeaderBodyLen)]
	if count, ok := headerFieldCount(scan); ok && count != 10 && count != 12 {
		return nil, fmt.Errorf(
			"%w: cbor: expected 10 or 12 header body fields, got %d",
			ErrInvalidHeader, count,
		)
	}
	// Every decoder below copies or materializes what it reads, and a
	// declared array length costs far more than the byte that declares it.
	// Bound the whole body by size and by item count first so no field, at
	// any depth, can cost more than a small constant.
	if len(msg) > maxHeaderBodyLen {
		return nil, fmt.Errorf(
			"%w: header body of %d bytes exceeds the %d byte limit",
			ErrInvalidHeader, len(msg), maxHeaderBodyLen,
		)
	}
	// Only the budget refusal is reported here: a truncated or otherwise
	// malformed body still gets the decoder's own error below.
	if err := cbor.CheckItemBudget(msg, maxHeaderBodyItems); errors.Is(err, cbor.ErrItemBudget) {
		return nil, fmt.Errorf(
			"%w: header body exceeds the %d item limit",
			ErrInvalidHeader, maxHeaderBodyItems,
		)
	}
	// Consensus headers use definite-length arrays. The era decoders may
	// differ on this check, but signing must reject either noncanonical form.
	if len(msg) > 0 && msg[0] == 0x9f {
		return nil, fmt.Errorf(
			"%w: cbor: header body must be a definite-length CBOR array",
			ErrInvalidHeader,
		)
	}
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

const (
	// maxHeaderBodyLen is the largest header body the agent decodes. A real
	// body is a few hundred bytes; the bound keeps each refused request from
	// costing a multiple of a frame in copies.
	maxHeaderBodyLen = 4096
	// maxHeaderBodyItems is the most CBOR data items a header body may hold,
	// counting every nested element. A twelve-field body holds 21, or 23 with an
	// announcement.
	maxHeaderBodyItems = 64
)

// maxHeaderFields is the largest field count a header body may have.
const maxHeaderFields = 12

// headerFieldCount reads the top-level array size without decoding its
// elements. ok is false when msg does not start with a readable array, so the
// caller's full decode reports that error. An indefinite-length array stops
// counting past maxHeaderFields, so count is then a lower bound.
func headerFieldCount(msg []byte) (count int, ok bool) {
	dec, err := cbor.NewStreamDecoder(msg)
	if err != nil {
		return 0, false
	}
	if len(msg) == 0 || msg[0] != 0x9f {
		n, _, _, err := dec.DecodeArrayHeader()
		return n, err == nil
	}
	if err := dec.Advance(1); err != nil {
		return 0, false
	}
	for count <= maxHeaderFields {
		pos := dec.Position()
		if pos >= len(msg) {
			return 0, false
		}
		if msg[pos] == 0xff {
			return count, true
		}
		if _, _, err := dec.Skip(); err != nil {
			return 0, false
		}
		count++
	}
	return count, true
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
