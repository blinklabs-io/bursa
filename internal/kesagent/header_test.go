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
	"runtime"
	"strings"
	"testing"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/kes"
	"github.com/blinklabs-io/gouroboros/ledger/babbage"
)

// headerSpec describes a Praos header body; zero fields take the values of the
// agent installed by newHeaderAgent.
type headerSpec struct {
	dijkstra  bool
	slot      uint64
	issuer    []byte
	hotVkey   []byte
	sequence  uint64
	kesPeriod uint64
	coldSig   []byte
	// blockNumber defaults to 1; a different value gives another header body
	// for the same slot.
	blockNumber uint64
}

// newHeaderAgent returns a sign-mode agent at KES period 5 (slot 50..59) with
// an opcert issued at period 3 with counter 7, and the header spec that
// matches it.
func newHeaderAgent(t *testing.T) (*Agent, coldKeyPair, headerSpec) {
	t.Helper()
	cold := newColdKey(t)
	a := testAgent(t, ModeSign, cold, kes.CardanoKesDepth, atPeriod(5))
	vkey, err := a.GenStagedKey()
	if err != nil {
		t.Fatalf("GenStagedKey: %v", err)
	}
	opcert := makeOpCert(t, vkey, 7, 3, cold)
	if _, err := a.InstallKey(opcert); err != nil {
		t.Fatalf("InstallKey: %v", err)
	}
	return a, cold, headerSpec{
		slot:      52,
		issuer:    cold.pub,
		hotVkey:   vkey,
		sequence:  7,
		kesPeriod: 3,
		coldSig:   opCertColdSig(t, opcert),
	}
}

// opCertColdSig returns the cold-key signature an encoded opcert carries.
func opCertColdSig(t *testing.T, opcert []byte) []byte {
	t.Helper()
	dec, err := bursa.DecodeOpCert(opcert)
	if err != nil {
		t.Fatalf("DecodeOpCert: %v", err)
	}
	return dec.ColdSig
}

func (s headerSpec) encode(t *testing.T) []byte {
	t.Helper()
	var hb babbage.BabbageBlockHeaderBody
	hb.BlockNumber = 1
	if s.blockNumber != 0 {
		hb.BlockNumber = s.blockNumber
	}
	hb.Slot = s.slot
	copy(hb.IssuerVkey[:], s.issuer)
	hb.VrfKey = make([]byte, 32)
	hb.VrfResult.Output = make([]byte, 64)
	hb.VrfResult.Proof = make([]byte, 80)
	hb.OpCert = babbage.BabbageOpCert{
		HotVkey: s.hotVkey, SequenceNumber: s.sequence, KesPeriod: s.kesPeriod, Signature: s.coldSig,
	}
	hb.ProtoVersion = babbage.BabbageProtoVersion{Major: 10}
	if s.dijkstra {
		hb.ProtoVersion.Major = 12
	}
	b, err := cbor.Encode(&hb)
	if err != nil {
		t.Fatalf("encode header body: %v", err)
	}
	if s.dijkstra {
		var fields []cbor.RawMessage
		if _, err := cbor.Decode(b, &fields); err != nil {
			t.Fatal(err)
		}
		fields = append(fields, cbor.RawMessage{0xf4}, cbor.RawMessage{0xf6})
		b, err = cbor.Encode(fields)
		if err != nil {
			t.Fatal(err)
		}
	}
	return b
}

func TestSignHeaderAcceptsMatchingHeaderBody(t *testing.T) {
	t.Parallel()
	for _, dijkstraHeader := range []bool{false, true} {
		t.Run(fmt.Sprintf("dijkstra=%t", dijkstraHeader), func(t *testing.T) {
			t.Parallel()
			a, _, spec := newHeaderAgent(t)
			spec.dijkstra = dijkstraHeader
			msg := spec.encode(t)
			sig, err := a.SignHeader(5, msg)
			if err != nil {
				t.Fatalf("SignHeader: %v", err)
			}
			if !kes.VerifySignedKES(spec.hotVkey, 5-3, msg, sig) {
				t.Fatal("signature does not verify")
			}
		})
	}
}

func TestSignHeaderRefusesUntypedOrMismatchedRequests(t *testing.T) {
	t.Parallel()
	for _, dijkstraHeader := range []bool{false, true} {
		t.Run(fmt.Sprintf("dijkstra=%t", dijkstraHeader), func(t *testing.T) {
			t.Parallel()
			other := newColdKey(t)
			// Each case breaks exactly one rule and names the rule that must refuse it,
			// so a different rule refusing the request does not satisfy the test.
			for _, tc := range []struct {
				name   string
				reason string
				spec   func(s *headerSpec)
				raw    func(valid []byte) []byte
			}{
				{name: "arbitrary bytes", reason: "unexpected", raw: func([]byte) []byte { return []byte("not a header") }},
				{name: "empty message", reason: "EOF", raw: func([]byte) []byte { return nil }},
				{name: "a different CBOR structure", reason: "cbor", raw: func([]byte) []byte {
					b, _ := cbor.Encode([]any{uint64(1), "x"})
					return b
				}},
				{name: "trailing data after the header", reason: "trailing", raw: func(v []byte) []byte { return append(v, 0x00) }},
				{name: "slot after the requested period", reason: "KES period", spec: func(s *headerSpec) { s.slot = 60 }},
				{name: "slot before the requested period", reason: "KES period", spec: func(s *headerSpec) { s.slot = 49 }},
				{name: "another pool's issuer key", reason: "issuer", spec: func(s *headerSpec) { s.issuer = other.pub }},
				{name: "another KES key", reason: "different KES key", spec: func(s *headerSpec) { s.hotVkey = make([]byte, 32) }},
				{name: "superseded issue counter", reason: "counter/period", spec: func(s *headerSpec) { s.sequence = 6 }},
				{name: "opcert start period not the installed one", reason: "counter/period", spec: func(s *headerSpec) { s.kesPeriod = 4 }},
				{name: "opcert signature not the installed one", reason: "cold signature", spec: func(s *headerSpec) { s.coldSig = make([]byte, 64) }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					a, _, spec := newHeaderAgent(t)
					spec.dijkstra = dijkstraHeader
					valid := spec.encode(t)
					if tc.spec != nil {
						tc.spec(&spec)
					}
					msg := spec.encode(t)
					if tc.raw != nil {
						msg = tc.raw(msg)
					}
					sig, err := a.SignHeader(5, msg)
					if !errors.Is(err, ErrInvalidHeader) ||
						!strings.Contains(err.Error(), tc.reason) {
						t.Fatalf(
							"SignHeader: got sig=%d bytes err=%v, want ErrInvalidHeader mentioning %q",
							len(sig),
							err,
							tc.reason,
						)
					}
					// A refusal leaves the key intact.
					if _, err := a.SignHeader(5, valid); err != nil {
						t.Fatalf("valid request after a refusal: %v", err)
					}
				})
			}
		})
	}
}

// TestSignHeaderStillEnforcesPeriodRules guards that typed validation sits in
// front of, not instead of, the existing period checks.
func TestSignHeaderStillEnforcesPeriodRules(t *testing.T) {
	t.Parallel()
	for _, dijkstraHeader := range []bool{false, true} {
		t.Run(fmt.Sprintf("dijkstra=%t", dijkstraHeader), func(t *testing.T) {
			t.Parallel()
			a, _, spec := newHeaderAgent(t)
			spec.dijkstra = dijkstraHeader
			spec.slot = 62 // period 6, in the future
			if _, err := a.SignHeader(6, spec.encode(t)); !errors.Is(
				err,
				ErrFuturePeriod,
			) {
				t.Fatalf("future period: got %v, want ErrFuturePeriod", err)
			}
			spec.slot = 42 // period 4, before the key's current period
			if _, err := a.SignHeader(4, spec.encode(t)); !errors.Is(
				err,
				ErrPastPeriod,
			) {
				t.Fatalf("past period: got %v, want ErrPastPeriod", err)
			}
		})
	}
}

// TestSignHeaderOneHeaderPerSlot guards the slot record: producers sharing an
// agent get one header body per slot, the identical body again for a retry,
// and nothing for an older slot.
func TestSignHeaderOneHeaderPerSlot(t *testing.T) {
	t.Parallel()
	for _, dijkstraHeader := range []bool{false, true} {
		t.Run(fmt.Sprintf("dijkstra=%t", dijkstraHeader), func(t *testing.T) {
			t.Parallel()
			a, _, spec := newHeaderAgent(t)
			spec.dijkstra = dijkstraHeader
			first := spec.encode(t)
			sig, err := a.SignHeader(5, first)
			if err != nil {
				t.Fatalf("SignHeader: %v", err)
			}
			retry, err := a.SignHeader(5, first)
			if err != nil {
				t.Fatalf("SignHeader retry of the same body: %v", err)
			}
			if !bytes.Equal(sig, retry) {
				t.Fatal("retry of the same body returned a different signature")
			}

			other := spec
			other.blockNumber = 2
			if _, err := a.SignHeader(5, other.encode(t)); !errors.Is(
				err,
				ErrSlotEquivocation,
			) {
				t.Fatalf("second body for slot 52: want ErrSlotEquivocation, got %v", err)
			}

			older := spec
			older.slot = 51
			if _, err := a.SignHeader(5, older.encode(t)); !errors.Is(
				err,
				ErrSlotRollback,
			) {
				t.Fatalf("slot 51 after 52: want ErrSlotRollback, got %v", err)
			}

			later := spec
			later.slot = 53
			later.blockNumber = 2
			if _, err := a.SignHeader(5, later.encode(t)); err != nil {
				t.Fatalf("slot 53: %v", err)
			}
			if slot, ok := lastSignedSlot(sole(t, a).guard); !ok || slot != 53 {
				t.Fatalf("last signed slot = %d %v, want 53 true", slot, ok)
			}
		})
	}
}

func TestSignHeaderRejectsMalformedDijkstraExtension(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		mutate func([]cbor.RawMessage) []cbor.RawMessage
	}{
		{"eleven fields", func(f []cbor.RawMessage) []cbor.RawMessage { return f[:11] }},
		{"thirteen fields", func(f []cbor.RawMessage) []cbor.RawMessage { return append(f, cbor.RawMessage{0xf6}) }},
		{"null certified", func(f []cbor.RawMessage) []cbor.RawMessage { f[10] = cbor.RawMessage{0xf6}; return f }},
		{"integer certified", func(f []cbor.RawMessage) []cbor.RawMessage { f[10] = cbor.RawMessage{0x00}; return f }},
		{"boolean announcement", func(f []cbor.RawMessage) []cbor.RawMessage { f[11] = cbor.RawMessage{0xf5}; return f }},
		{"short announcement", func(f []cbor.RawMessage) []cbor.RawMessage { f[11], _ = cbor.Encode([]any{make([]byte, 32)}); return f }},
		{"short announced hash", func(f []cbor.RawMessage) []cbor.RawMessage {
			f[11], _ = cbor.Encode([]any{make([]byte, 31), uint64(1)})
			return f
		}},
		{"oversized announced size", func(f []cbor.RawMessage) []cbor.RawMessage {
			f[11], _ = cbor.Encode([]any{make([]byte, 32), uint64(1) << 32})
			return f
		}},
		{"null announced size", func(f []cbor.RawMessage) []cbor.RawMessage {
			f[11], _ = cbor.Encode([]any{make([]byte, 32), nil})
			return f
		}},
		{"undefined announced size", func(f []cbor.RawMessage) []cbor.RawMessage {
			f[11], _ = cbor.Encode([]any{make([]byte, 32), cbor.RawMessage{0xf7}})
			return f
		}},

		{"negative announced size", func(f []cbor.RawMessage) []cbor.RawMessage {
			f[11], _ = cbor.Encode([]any{make([]byte, 32), int64(-1)})
			return f
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, _, spec := newHeaderAgent(t)
			spec.dijkstra = true
			valid := spec.encode(t)
			var fields []cbor.RawMessage
			if _, err := cbor.Decode(valid, &fields); err != nil {
				t.Fatal(err)
			}
			invalid, err := cbor.Encode(tc.mutate(fields))
			if err != nil {
				t.Fatal(err)
			}
			guard := sole(t, a).guard
			floor, floorSet := guard.Floor()
			if sig, err := a.SignHeader(5, invalid); !errors.Is(err, ErrInvalidHeader) || len(sig) != 0 {
				t.Fatalf("malformed extension signed: signature length %d, error %v", len(sig), err)
			}
			if after, set := guard.Floor(); after != floor || set != floorSet {
				t.Fatal("rejected header changed the period floor")
			}
			if _, ok := lastSignedSlot(guard); ok {
				t.Fatal("rejected header advanced the signed-slot guard")
			}
			if _, err := a.SignHeader(5, valid); err != nil {
				t.Fatalf("valid request after rejection: %v", err)
			}
		})
	}
}

func TestSignHeaderAcceptsDijkstraAnnouncementSizeBounds(t *testing.T) {
	t.Parallel()
	for _, size := range []uint64{0, 1<<32 - 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			t.Parallel()
			a, _, spec := newHeaderAgent(t)
			spec.dijkstra = true
			var fields []cbor.RawMessage
			if _, err := cbor.Decode(spec.encode(t), &fields); err != nil {
				t.Fatal(err)
			}
			fields[10] = cbor.RawMessage{0xf5}
			fields[11], _ = cbor.Encode([]any{make([]byte, 32), size})
			msg, err := cbor.Encode(fields)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := a.SignHeader(5, msg)
			if err != nil {
				t.Fatal(err)
			}
			if !kes.VerifySignedKES(spec.hotVkey, 5-spec.kesPeriod, msg, sig) {
				t.Fatal("signature does not verify over original announcement body")
			}
		})
	}
}

// hostileNullArray returns a definite-length CBOR array of n nulls, or the
// indefinite-length form, which fits in a few hundred kilobytes of frame.
func hostileNullArray(n int, indefinite bool) []byte {
	var b []byte
	if indefinite {
		b = append(b, 0x9f)
	} else {
		b = append(b, 0x9a, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	b = append(b, bytes.Repeat([]byte{0xf6}, n)...)
	if indefinite {
		b = append(b, 0xff)
	}
	return b
}

// TestDecodeHeaderBodyRefusesOversizedArrayBeforeMaterializing proves the
// field count is checked before the fields are decoded: a frame-sized array of
// nulls is refused without allocating its elements.
func TestDecodeHeaderBodyRefusesOversizedArrayBeforeMaterializing(t *testing.T) {
	// Not t.Parallel: reads process-wide allocation counters (runtime.MemStats).
	const (
		elements   = 786_000
		allocLimit = 1 << 20 // the old decode allocates ~24 MiB here
	)
	for _, indefinite := range []bool{false, true} {
		msg := hostileNullArray(elements, indefinite)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, err := decodeHeaderBody(msg)
		runtime.ReadMemStats(&after)
		if !errors.Is(err, ErrInvalidHeader) ||
			!strings.Contains(err.Error(), "expected 10 or 12 header body fields") {
			t.Fatalf("indefinite=%t: got %v, want ErrInvalidHeader naming the 10 or 12 field rule", indefinite, err)
		}
		if got := after.TotalAlloc - before.TotalAlloc; got > allocLimit {
			t.Fatalf("indefinite=%t: refusing %d elements allocated %d bytes, want <= %d",
				indefinite, elements, got, allocLimit)
		}
	}
}

// TestDecodeHeaderBodyBoundsFieldCountScan proves the field-count scan of an
// indefinite array does not buffer a frame-sized first field: the body is
// refused by the byte limit with a small constant allocation.
func TestDecodeHeaderBodyBoundsFieldCountScan(t *testing.T) {
	// Not t.Parallel: reads process-wide allocation counters (runtime.MemStats).
	const (
		elements   = 780_000
		allocLimit = 1 << 18 // the unbounded scan allocates ~2 MiB here
	)
	msg := append([]byte{0x9f}, hostileNullArray(elements, false)...)
	msg = append(msg, 0xff)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := decodeHeaderBody(msg)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrInvalidHeader) || !strings.Contains(err.Error(), "byte limit") {
		t.Fatalf("got %v, want ErrInvalidHeader naming the byte limit", err)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > allocLimit {
		t.Fatalf("refusing a %d byte body allocated %d bytes, want <= %d",
			len(msg), got, allocLimit)
	}
}

// TestDecodeHeaderBodyRefusesTaggedBodyBeforeMaterializing proves a CBOR tag
// in front of the array cannot route around the field-count check: the tag is
// skipped by the element decode, so a tagged body is refused outright.
func TestDecodeHeaderBodyRefusesTaggedBodyBeforeMaterializing(t *testing.T) {
	// Not t.Parallel: reads process-wide allocation counters (runtime.MemStats).
	const (
		elements   = 786_000
		allocLimit = 1 << 20
	)
	for _, tc := range []struct {
		name   string
		prefix []byte
	}{
		{"one-byte tag", []byte{0xc6}},
		{"two-byte tag head", []byte{0xd8, 0x20}},
		{"four-byte tag head", []byte{0xd9, 0x01, 0x00}},
		{"nested tags", []byte{0xc6, 0xc6}},
	} {
		for _, indefinite := range []bool{false, true} {
			msg := append(append([]byte{}, tc.prefix...), hostileNullArray(elements, indefinite)...)
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			_, err := decodeHeaderBody(msg)
			runtime.ReadMemStats(&after)
			if !errors.Is(err, ErrInvalidHeader) ||
				!strings.Contains(err.Error(), "must not be tagged") {
				t.Fatalf("%s indefinite=%t: got %v, want ErrInvalidHeader refusing a tagged body", tc.name, indefinite, err)
			}
			if got := after.TotalAlloc - before.TotalAlloc; got > allocLimit {
				t.Fatalf("%s indefinite=%t: refusing a tagged body allocated %d bytes, want <= %d",
					tc.name, indefinite, got, allocLimit)
			}
		}
	}
}

// hostileShapes returns frame-sized encodings of every variable-size CBOR
// item kind a header body field could be replaced with.
func hostileShapes(n int) []struct {
	name string
	item []byte
} {
	rep := func(unit []byte, count int) []byte { return bytes.Repeat(unit, count) }
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	u32 := func(v int) []byte {
		return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
	}
	return []struct {
		name string
		item []byte
	}{
		{"definite array", hostileNullArray(n, false)},
		{"indefinite array", hostileNullArray(n, true)},
		{"tagged definite array", append([]byte{0xc6}, hostileNullArray(n, false)...)},
		{"tagged indefinite array", append([]byte{0xc6}, hostileNullArray(n, true)...)},
		{"definite map", cat([]byte{0xba}, u32(n/2), rep([]byte{0xf6}, n))},
		{"indefinite map", cat([]byte{0xbf}, rep([]byte{0xf6}, n), []byte{0xff})},
		{"tagged definite map", cat([]byte{0xc6, 0xba}, u32(n/2), rep([]byte{0xf6}, n))},
		{"nested arrays", cat(rep([]byte{0x81}, n), []byte{0xf6})},
		{"array of empty arrays", cat([]byte{0x9a}, u32(n), rep([]byte{0x80}, n))},
		{"nested tags", cat(rep([]byte{0xc6}, n), []byte{0xf6})},
		{"definite byte string", cat([]byte{0x5a}, u32(n), rep([]byte{0}, n))},
		{"indefinite byte string", cat([]byte{0x5f}, rep([]byte{0x41, 0}, n/2), []byte{0xff})},
		{"definite text string", cat([]byte{0x7a}, u32(n), rep([]byte{'a'}, n))},
		{"indefinite text string", cat([]byte{0x7f}, rep([]byte{0x61, 'a'}, n/2), []byte{0xff})},
	}
}

// TestDecodeHeaderBodyRefusesHostileFieldsBeforeMaterializing replaces each
// field of a valid 10-field Praos and 12-field Dijkstra body with every
// frame-sized hostile item kind and requires a refusal that allocates a small
// constant, however the item would otherwise be materialized.
func TestDecodeHeaderBodyRefusesHostileFieldsBeforeMaterializing(t *testing.T) {
	// Not t.Parallel: reads process-wide allocation counters (runtime.MemStats).
	const (
		itemLen    = 780_000
		allocLimit = 1 << 20
	)
	_, _, spec := newHeaderAgent(t)
	for _, dijkstraHeader := range []bool{false, true} {
		spec.dijkstra = dijkstraHeader
		var fields []cbor.RawMessage
		if _, err := cbor.Decode(spec.encode(t), &fields); err != nil {
			t.Fatal(err)
		}
		for i := range fields {
			for _, shape := range hostileShapes(itemLen) {
				msg := []byte{0x80 | byte(len(fields))}
				for j, f := range fields {
					if j == i {
						f = shape.item
					}
					msg = append(msg, f...)
				}
				var before, after runtime.MemStats
				runtime.GC()
				runtime.ReadMemStats(&before)
				_, err := decodeHeaderBody(msg)
				runtime.ReadMemStats(&after)
				got := after.TotalAlloc - before.TotalAlloc
				if !errors.Is(err, ErrInvalidHeader) {
					t.Fatalf("fields=%d field=%d %s: got %v, want ErrInvalidHeader",
						len(fields), i, shape.name, err)
				}
				if got > allocLimit {
					t.Errorf("fields=%d field=%d %s: refusal allocated %d bytes, want <= %d",
						len(fields), i, shape.name, got, allocLimit)
				}
			}
		}
	}
}

// TestDecodeHeaderBodyBoundsBodyLength pins the length bound: a body of
// exactly maxHeaderBodyLen bytes reaches the field decoders and one byte more
// is refused before any decoding.
func TestDecodeHeaderBodyBoundsBodyLength(t *testing.T) {
	t.Parallel()
	pad := func(total int) []byte {
		// array(10) holding one byte string that pads the body to total bytes.
		n := total - 4 - 9
		msg := []byte{0x8a, 0x59, byte(n >> 8), byte(n)}
		msg = append(msg, make([]byte, n)...)
		return append(msg, bytes.Repeat([]byte{0xf6}, 9)...)
	}
	if _, err := decodeHeaderBody(pad(maxHeaderBodyLen)); err == nil ||
		strings.Contains(err.Error(), "byte limit") {
		t.Fatalf("body of %d bytes: got %v, want a field decode error", maxHeaderBodyLen, err)
	}
	if _, err := decodeHeaderBody(pad(maxHeaderBodyLen + 1)); !errors.Is(err, ErrInvalidHeader) ||
		!strings.Contains(err.Error(), "byte limit") {
		t.Fatalf("body of %d bytes: got %v, want the length refusal", maxHeaderBodyLen+1, err)
	}
}

// TestDecodeHeaderBodyBoundsItemCount pins the item bound independently of the
// length bound: a body well under maxHeaderBodyLen whose announcement holds
// maxHeaderBodyItems nulls is refused before the ledger decoder materializes
// them, and a body at exactly the bound is not.
func TestDecodeHeaderBodyBoundsItemCount(t *testing.T) {
	t.Parallel()
	_, _, spec := newHeaderAgent(t)
	spec.dijkstra = true
	var fields []cbor.RawMessage
	if _, err := cbor.Decode(spec.encode(t), &fields); err != nil {
		t.Fatal(err)
	}
	build := func(nulls int) []byte {
		msg := []byte{0x8c}
		for i, f := range fields {
			if i == 11 {
				f = hostileNullArray(nulls, false)
			}
			msg = append(msg, f...)
		}
		return msg
	}
	var fixed int
	// fixed is the items the body holds outside the announcement's elements.
	for n := 0; ; n++ {
		if cbor.CheckItemBudget(build(0), n) == nil {
			fixed = n
			break
		}
	}
	if _, err := decodeHeaderBody(build(maxHeaderBodyItems - fixed)); err == nil ||
		strings.Contains(err.Error(), "item limit") {
		t.Fatalf("body at the item bound: got %v, want a field decode error", err)
	}
	if _, err := decodeHeaderBody(build(maxHeaderBodyItems - fixed + 1)); !errors.Is(err, ErrInvalidHeader) ||
		!strings.Contains(err.Error(), "item limit") {
		t.Fatalf("body past the item bound: got %v, want the item refusal", err)
	}
}

// TestDecodeHeaderBodyAcceptsAnnouncementShapes pins that the bounds leave a
// null announcement and a real two-element announcement accepted.
func TestDecodeHeaderBodyAcceptsAnnouncementShapes(t *testing.T) {
	t.Parallel()
	_, _, spec := newHeaderAgent(t)
	spec.dijkstra = true
	var fields []cbor.RawMessage
	if _, err := cbor.Decode(spec.encode(t), &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 12 {
		t.Fatalf("dijkstra body has %d fields, want 12", len(fields))
	}
	real, err := cbor.Encode([]any{make([]byte, 32), uint64(1234)})
	if err != nil {
		t.Fatal(err)
	}
	for name, announcement := range map[string]cbor.RawMessage{
		"null": {0xf6}, "announced": real,
	} {
		fields[11] = announcement
		msg, err := cbor.Encode(fields)
		if err != nil {
			t.Fatal(err)
		}
		hb, err := decodeHeaderBody(msg)
		if err != nil || hb.Slot != spec.slot {
			t.Fatalf("%s: slot/err = %v", name, err)
		}
	}
}

// TestDecodeHeaderBodyRefusesTaggedValidBody pins that a tag in front of an
// otherwise valid body is not accepted.
func TestDecodeHeaderBodyRefusesTaggedValidBody(t *testing.T) {
	t.Parallel()
	_, _, spec := newHeaderAgent(t)
	for _, dijkstraHeader := range []bool{false, true} {
		spec.dijkstra = dijkstraHeader
		msg := append([]byte{0xc6}, spec.encode(t)...)
		if _, err := decodeHeaderBody(msg); !errors.Is(err, ErrInvalidHeader) ||
			!strings.Contains(err.Error(), "must not be tagged") {
			t.Fatalf("dijkstra=%t: got %v", dijkstraHeader, err)
		}
	}
}

func TestDecodeHeaderBodyRefusesWrongFieldCounts(t *testing.T) {
	t.Parallel()
	for _, indefinite := range []bool{false, true} {
		for _, n := range []int{0, 1, 9, 11, 13, 100} {
			msg := hostileNullArray(n, indefinite)
			if !indefinite {
				msg = append([]byte{0x98, byte(n)}, msg[5:]...)
			}
			_, err := decodeHeaderBody(msg)
			if !errors.Is(err, ErrInvalidHeader) ||
				!strings.Contains(err.Error(), "expected 10 or 12 header body fields") {
				t.Fatalf("indefinite=%t n=%d: got %v", indefinite, n, err)
			}
		}
	}
}

// TestDecodeHeaderBodyFollowsLedgerOnIndefiniteArray pins that the agent
// treats an indefinite-length encoding of an otherwise valid body as the
// ledger decoder for its era does, so it never signs a body a node would
// reject. The Babbage decoder requires a definite-length body; the Dijkstra
// decoder still accepts either encoding.
func TestDecodeHeaderBodyFollowsLedgerOnIndefiniteArray(t *testing.T) {
	t.Parallel()
	_, _, spec := newHeaderAgent(t)
	for _, dijkstraHeader := range []bool{false, true} {
		spec.dijkstra = dijkstraHeader
		msg := spec.encode(t)
		indef := append([]byte{0x9f}, msg[1:]...)
		indef = append(indef, 0xff)
		hb, err := decodeHeaderBody(indef)
		if dijkstraHeader {
			if err != nil || hb.Slot != spec.slot {
				t.Fatalf("dijkstra: slot/err = %v", err)
			}
			continue
		}
		if !errors.Is(err, ErrInvalidHeader) {
			t.Fatalf("babbage: got %v, want ErrInvalidHeader", err)
		}
	}
}
