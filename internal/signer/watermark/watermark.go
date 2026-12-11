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

package watermark

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"unicode/utf8"

	"github.com/blinklabs-io/bursa/internal/signer/backend"
)

// ErrConflict indicates a different payload was already signed for (key, scope).
var ErrConflict = errors.New(
	"watermark conflict: divergent payload for the same key and scope",
)

// ErrCounterRegression indicates a monotonic counter was not strictly greater
// than the highest already recorded for (key, scope). It is the anti-double-sign
// guard for operational-certificate issue counters.
var ErrCounterRegression = errors.New(
	"watermark conflict: counter is not strictly greater than the highest already signed",
)

const (
	readinessProbeRecordKey   = "__bursa_readiness_probe__"
	readinessProbePayloadHash = "0000000000000000000000000000000000000000000000000000000000000000"
	readinessProbeCounter     = "0000000000000000"
	maxWarningRecords         = 65_536
)

// Mode controls how the coordinator applies the watermark.
type Mode string

const (
	ModeOff     Mode = "off"
	ModeWarn    Mode = "warn"
	ModeEnforce Mode = "enforce"
)

// Watermark records and guards signed payloads.
type Watermark interface {
	// Check returns ErrConflict if a different payload was recorded for (key, scope).
	Check(
		ctx context.Context,
		key backend.KeyHash,
		scope string,
		payload []byte,
	) error
	// CheckAndCommit atomically checks for a divergent payload and records this
	// payload when no record exists. Enforce-mode callers must use this instead
	// of a separate Check followed by Commit.
	CheckAndCommit(
		ctx context.Context,
		key backend.KeyHash,
		scope string,
		payload []byte,
	) error
	// Commit records that payload was signed for (key, scope).
	// Implementations must be first-writer-wins: a second Commit for the same
	// (key, scope) with a different payload silently keeps the original record.
	Commit(
		ctx context.Context,
		key backend.KeyHash,
		scope string,
		payload []byte,
	) error
}

// CounterWatermark guards a strictly-increasing per-(key, scope) counter, such
// as an operational-certificate issue counter. It is a distinct guard from the
// divergent-payload Watermark: here the invariant is monotonicity (each recorded
// value must exceed the previous), not payload equality. The Mem, Sqlite and
// Postgres stores implement both interfaces on the same backing store.
type CounterWatermark interface {
	// CounterFor returns the highest counter recorded for (key, scope) and
	// whether any record exists. It performs no mutation.
	CounterFor(
		ctx context.Context,
		key backend.KeyHash,
		scope string,
	) (uint64, bool, error)
	// CheckAndCommitCounter atomically records counter as the new highest for
	// (key, scope) if and only if it is strictly greater than the highest already
	// recorded (or none exists). It returns ErrCounterRegression, recording
	// nothing, when counter is not strictly greater. The check and commit are a
	// single atomic operation so that two concurrent callers with the same
	// counter cannot both succeed.
	CheckAndCommitCounter(
		ctx context.Context,
		key backend.KeyHash,
		scope string,
		counter uint64,
	) error
	// CheckAndRaiseFloor atomically records value for (key, scope) if no
	// record exists or value is at least the recorded one. It returns
	// ErrCounterRegression, recording nothing, when value is lower. Equal
	// values succeed, so a floor can be reported again unchanged.
	CheckAndRaiseFloor(
		ctx context.Context,
		key backend.KeyHash,
		scope string,
		value uint64,
	) error
	// CheckAndCommitCounters validates and records every op for key in one
	// atomic operation: if any op's check fails, none is written. A failed
	// check returns a *CounterRegressionError, which satisfies
	// errors.Is(err, ErrCounterRegression) and names the refused scope. Each
	// op applies the same rule as the single-scope method of its Kind, and
	// the first refused op in argument order is reported. Ops must name
	// distinct scopes. The SQL stores lock rows in argument order, so callers
	// must pass ops in one consistent order per scope set, a CounterEqual
	// generation first.
	CheckAndCommitCounters(
		ctx context.Context,
		key backend.KeyHash,
		ops ...CounterOp,
	) error
}

// SlotPruner is implemented by stores that can delete the payload records a
// slot guard no longer needs.
type SlotPruner interface {
	// PruneSlotRecords deletes the payload records of key whose scope is
	// scopePrefix followed by a slot below the given slot, written in
	// canonical decimal as strconv.FormatUint writes it: any uint64, with no
	// sign and no leading zero. It leaves every other record alone: other
	// keys, other prefixes, and scopes whose suffix is not such a decimal. It
	// returns how many it deleted.
	PruneSlotRecords(
		ctx context.Context,
		key backend.KeyHash,
		scopePrefix string,
		below uint64,
	) (int64, error)
}

// FloorCommitWatermark is implemented by stores that can raise a counter
// floor and record a payload in one atomic operation, which for a database
// store is one round trip instead of two.
type FloorCommitWatermark interface {
	// CheckAndRaiseFloorAndCommit applies CheckAndRaiseFloor to (key,
	// floorScope) with floor and, only when that succeeds, CheckAndCommit to
	// (key, scope) with payload. A refused floor returns
	// ErrCounterRegression and writes nothing. A payload that differs from
	// the one recorded for scope returns ErrConflict and leaves the floor
	// raised, as the two calls made one after the other would.
	CheckAndRaiseFloorAndCommit(
		ctx context.Context,
		key backend.KeyHash,
		floorScope string,
		floor uint64,
		scope string,
		payload []byte,
	) error
}

// CounterOpKind selects the check a CounterOp applies to its scope.
type CounterOpKind int

const (
	// CounterStrict records Value only if it exceeds the stored one, as
	// CheckAndCommitCounter does.
	CounterStrict CounterOpKind = iota
	// CounterFloor records Value if no record exists or Value is at least the
	// stored one, as CheckAndRaiseFloor does.
	CounterFloor
	// CounterFloorFrom records Value if no record exists or
	// Min <= stored <= Value.
	CounterFloorFrom
	// CounterEqual records nothing. It requires the stored value, counted as
	// 0 when no record exists, to equal Value, and the SQL stores hold that
	// record locked against a concurrent AdminResetCounters bump until the
	// transaction ends. The record is created at 0 if absent. It is a
	// generation fence: pass it first, so every writer locks the generation
	// before any other row.
	CounterEqual
)

// CounterOp is one scope's check-and-record within CheckAndCommitCounters.
type CounterOp struct {
	Scope string
	Value uint64
	Kind  CounterOpKind
	// Min is the lower bound on the stored value for CounterFloorFrom.
	Min uint64
}

// allows reports whether the op accepts the stored value (none when !exists).
func (o CounterOp) allows(stored uint64, exists bool) bool {
	if o.Kind == CounterEqual {
		return !exists && o.Value == 0 || exists && stored == o.Value
	}
	if !exists {
		return true
	}
	switch o.Kind {
	case CounterFloor:
		return o.Value >= stored
	case CounterFloorFrom:
		return o.Value >= stored && stored >= o.Min
	case CounterStrict:
		return o.Value > stored
	case CounterEqual:
		return false // returned above
	default:
		return false
	}
}

// CounterRegressionError is returned by CheckAndCommitCounters when the check
// of Scope fails. It satisfies errors.Is(err, ErrCounterRegression).
type CounterRegressionError struct {
	Scope string
}

func (e *CounterRegressionError) Error() string {
	return fmt.Sprintf("%v (scope %q)", ErrCounterRegression, e.Scope)
}

func (e *CounterRegressionError) Is(
	target error,
) bool {
	return target == ErrCounterRegression
}

// validateCounterOps rejects an empty op list, an unknown kind and duplicate
// scopes, which could not be checked and written atomically against one row.
func validateCounterOps(ops []CounterOp) error {
	if len(ops) == 0 {
		return errors.New("counter watermark: no ops")
	}
	seen := make(map[string]struct{}, len(ops))
	for _, o := range ops {
		if o.Kind < CounterStrict || o.Kind > CounterEqual {
			return fmt.Errorf("counter watermark: unknown op kind %d", o.Kind)
		}
		if _, dup := seen[o.Scope]; dup {
			return fmt.Errorf("counter watermark: duplicate scope %q", o.Scope)
		}
		seen[o.Scope] = struct{}{}
	}
	return nil
}

// Pinger is an optional interface a Watermark store implements when it has a
// remote or file dependency whose writeability the readiness probe can verify.
// Stores without an external dependency (e.g. MemWatermark) need not implement
// it; the readiness probe treats their absence as always-ready.
type Pinger interface {
	// Ping verifies the store's backing dependency accepts required writes.
	Ping(ctx context.Context) error
}

// counterEncode renders a uint64 as a fixed-width, big-endian hex string so that
// lexicographic string comparison (used by the sqlite and postgres stores)
// matches numeric comparison, and no lossy uint64->int64 conversion is needed.
func counterEncode(counter uint64) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], counter)
	return hex.EncodeToString(b[:])
}

// counterDecode reverses counterEncode, rejecting any value that is not exactly
// 8 hex-encoded bytes.
func counterDecode(s string) (uint64, error) {
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 8 {
		return 0, errors.New("corrupt stored counter")
	}
	return binary.BigEndian.Uint64(raw), nil
}

// Compile-time proof the in-process and sqlite stores satisfy both guards.
var (
	_ Watermark        = (*MemWatermark)(nil)
	_ CounterWatermark = (*MemWatermark)(nil)
	_ SlotPruner       = (*SqliteWatermark)(nil)
	_ SlotPruner       = (*PostgresWatermark)(nil)
	_ Watermark        = (*SqliteWatermark)(nil)
	_ CounterWatermark = (*SqliteWatermark)(nil)
	_ Pinger           = (*SqliteWatermark)(nil)
)

func recordKey(
	key backend.KeyHash,
	scope string,
) string {
	return key.String() + "|" + scope
}

func digest(payload []byte) [32]byte { return sha256.Sum256(payload) }

// MemWatermark is an in-memory Watermark. It is non-durable: all records are
// lost on process restart. NewMemWatermark retains every record so enforced
// watermarks never lose replay protection. NewWarningMemWatermark bounds
// payload records for warning-only operation.
type MemWatermark struct {
	mu          sync.Mutex
	records     map[string][32]byte
	counters    map[string]uint64
	recordLimit int
	recordOrder []string
	recordHead  int
}

// NewMemWatermark builds an empty, non-evicting in-memory watermark.
func NewMemWatermark() *MemWatermark {
	return newMemWatermark(0)
}

// NewWarningMemWatermark builds an in-memory watermark for warning mode. It
// retains the latest 65,536 first-written payload scopes in FIFO order. Counter
// watermarks are not evicted.
func NewWarningMemWatermark() *MemWatermark {
	return newMemWatermark(maxWarningRecords)
}

func newMemWatermark(recordLimit int) *MemWatermark {
	return &MemWatermark{
		records:     map[string][32]byte{},
		counters:    map[string]uint64{},
		recordLimit: recordLimit,
	}
}

func (m *MemWatermark) Check(
	_ context.Context,
	key backend.KeyHash,
	scope string,
	payload []byte,
) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if prev, ok := m.records[recordKey(key, scope)]; ok &&
		prev != digest(payload) {
		return ErrConflict
	}
	return nil
}

func (m *MemWatermark) CheckAndCommit(
	_ context.Context,
	key backend.KeyHash,
	scope string,
	payload []byte,
) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := recordKey(key, scope)
	d := digest(payload)
	if prev, ok := m.records[k]; ok {
		if prev != d {
			return ErrConflict
		}
		return nil
	}
	m.commitRecord(k, d)
	return nil
}

func (m *MemWatermark) Commit(
	_ context.Context,
	key backend.KeyHash,
	scope string,
	payload []byte,
) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := recordKey(key, scope)
	if _, ok := m.records[k]; !ok {
		m.commitRecord(k, digest(payload))
	}
	return nil
}

// commitRecord records a new key while m.mu is held. A positive limit uses a
// fixed-size FIFO ring; repeated commits do not refresh an existing key's age.
func (m *MemWatermark) commitRecord(k string, d [32]byte) {
	if m.recordLimit > 0 && len(m.records) == m.recordLimit {
		delete(m.records, m.recordOrder[m.recordHead])
		m.recordOrder[m.recordHead] = k
		m.recordHead = (m.recordHead + 1) % m.recordLimit
	} else if m.recordLimit > 0 {
		m.recordOrder = append(m.recordOrder, k)
	}
	m.records[k] = d
}

func (m *MemWatermark) CounterFor(
	_ context.Context,
	key backend.KeyHash,
	scope string,
) (uint64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.counters[recordKey(key, scope)]
	return v, ok, nil
}

func (m *MemWatermark) CheckAndCommitCounter(
	_ context.Context,
	key backend.KeyHash,
	scope string,
	counter uint64,
) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := recordKey(key, scope)
	if prev, ok := m.counters[k]; ok && counter <= prev {
		return ErrCounterRegression
	}
	m.counters[k] = counter
	return nil
}

func (m *MemWatermark) CheckAndCommitCounters(
	_ context.Context,
	key backend.KeyHash,
	ops ...CounterOp,
) error {
	if err := validateCounterOps(ops); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, o := range ops {
		prev, ok := m.counters[recordKey(key, o.Scope)]
		if !o.allows(prev, ok) {
			return &CounterRegressionError{Scope: o.Scope}
		}
	}
	for _, o := range ops {
		if o.Kind != CounterEqual {
			m.counters[recordKey(key, o.Scope)] = o.Value
		}
	}
	return nil
}

func (m *MemWatermark) CheckAndRaiseFloor(
	_ context.Context,
	key backend.KeyHash,
	scope string,
	value uint64,
) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := recordKey(key, scope)
	if prev, ok := m.counters[k]; ok && value < prev {
		return ErrCounterRegression
	}
	m.counters[k] = value
	return nil
}

func (m *MemWatermark) CheckAndRaiseFloorAndCommit(
	_ context.Context,
	key backend.KeyHash,
	floorScope string,
	floor uint64,
	scope string,
	payload []byte,
) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	fk := recordKey(key, floorScope)
	if prev, ok := m.counters[fk]; ok && floor < prev {
		return ErrCounterRegression
	}
	m.counters[fk] = floor
	k := recordKey(key, scope)
	d := digest(payload)
	if prev, ok := m.records[k]; ok {
		if prev != d {
			return ErrConflict
		}
		return nil
	}
	m.commitRecord(k, d)
	return nil
}

// slotPruneArgs builds the arguments of the PruneSlotRecords statements: the
// record key prefix, an exclusive upper bound of the prefix range, the
// prefix length in characters, and the bound slot's decimal length and text.
func slotPruneArgs(key backend.KeyHash, scopePrefix string, below uint64) []any {
	prefix := recordKey(key, scopePrefix)
	bound := strconv.FormatUint(below, 10)
	return []any{
		prefix,
		prefixEnd(prefix),
		utf8.RuneCountInString(prefix),
		len(bound),
		bound,
	}
}

// prefixEnd returns a string above, in byte order, every string that starts
// with prefix: prefix cut after its last ASCII byte below 0x7f, with that
// byte incremented. Cutting at an ASCII byte keeps the result valid UTF-8.
// A record key always holds the ASCII "|" separator; a prefix without such a
// byte yields prefix itself, an empty range.
func prefixEnd(prefix string) string {
	for i := len(prefix) - 1; i >= 0; i-- {
		if c := prefix[i]; c < 0x7f {
			return prefix[:i] + string(rune(c+1))
		}
	}
	return prefix
}
