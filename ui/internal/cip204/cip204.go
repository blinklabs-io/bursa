// Copyright 2026 Blink Labs Software
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package cip204 reads and writes CIP-204 holder answers on governance actions:
// a version-1 record under transaction metadata label 1695, proven by the
// answering stake key's presence in the transaction's required signers.
package cip204

import (
	"errors"
	"fmt"
	"math/big"
	"slices"

	lcommon "github.com/blinklabs-io/gouroboros/ledger/common"
)

// Label is the transaction metadata label CIP-204 records use.
const Label uint64 = 1695

// Version is the only record version this package reads or writes.
const Version uint64 = 1

// Record keys, in the ascending order an encoder must emit them.
const (
	keyVersion    uint64 = 0
	keyCredential uint64 = 1
	keyAnswers    uint64 = 2
)

// Credential tags of the ledger's credential encoding. Only key hashes are
// accepted; the script tag is reserved by the CIP.
const (
	credentialKey    uint64 = 0
	credentialScript uint64 = 1
)

const (
	hashSize   = 28
	actionSize = 32
)

// Choice is an answer: the ledger's vote encoding.
type Choice uint8

const (
	No      Choice = 0
	Yes     Choice = 1
	Abstain Choice = 2
)

// Valid reports whether c is one of the three defined choices.
func (c Choice) Valid() bool { return c <= Abstain }

// Errors a decoder or encoder reports, wrapped with the rule that failed.
var (
	// ErrMalformed marks a record that does not match the version-1 CDDL.
	ErrMalformed = errors.New("cip204: malformed record")
	// ErrUnsupportedVersion marks a record whose version is not 1.
	ErrUnsupportedVersion = errors.New("cip204: unsupported record version")
	// ErrScriptCredential marks a record whose credential is a script hash.
	ErrScriptCredential = errors.New("cip204: script credentials are not supported")
	// ErrSignerNotRequired marks a record whose stake key hash is not among the
	// transaction's required signers, so the ledger never proved it.
	ErrSignerNotRequired = errors.New(
		"cip204: stake key hash is not a required signer",
	)
)

// ActionID identifies a governance action by the transaction that submitted it
// and the action's index in that transaction.
type ActionID struct {
	TxHash [actionSize]byte
	Index  uint16
}

// Answer is one choice on one governance action.
type Answer struct {
	Action ActionID
	Choice Choice
}

// Record is a version-1 holder answer: the answering stake key hash and its
// answers in list order. A later answer on the same action replaces an earlier
// one when records are counted.
type Record struct {
	Stake   [hashSize]byte
	Answers []Answer
}

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, args...))
}

func mUint(n uint64) lcommon.TransactionMetadatum {
	return lcommon.MetaInt{Value: new(big.Int).SetUint64(n)}
}

func mBytes(b []byte) lcommon.TransactionMetadatum {
	return lcommon.MetaBytes{Value: slices.Clone(b)}
}

func mList(items ...lcommon.TransactionMetadatum) lcommon.TransactionMetadatum {
	return lcommon.MetaList{Items: items}
}

// Encode builds the metadatum stored under Label. Keys are emitted in
// ascending order without duplicates, as the CIP requires of encoders.
func Encode(r Record) (lcommon.TransactionMetadatum, error) {
	if len(r.Answers) == 0 {
		return nil, malformed("no answers")
	}
	answers := make([]lcommon.TransactionMetadatum, len(r.Answers))
	for i, a := range r.Answers {
		if !a.Choice.Valid() {
			return nil, malformed("answer %d: unknown choice %d", i, a.Choice)
		}
		answers[i] = mList(
			mList(mBytes(a.Action.TxHash[:]), mUint(uint64(a.Action.Index))),
			mUint(uint64(a.Choice)),
		)
	}
	return lcommon.MetaMap{Pairs: []lcommon.MetaPair{
		{Key: mUint(keyVersion), Value: mUint(Version)},
		{
			Key: mUint(keyCredential),
			Value: mList(
				mUint(credentialKey),
				mBytes(r.Stake[:]),
			),
		},
		{Key: mUint(keyAnswers), Value: mList(answers...)},
	}}, nil
}

// Decode reads the value stored under Label of a transaction whose required
// signers are given. It applies the CIP's record validity rules: any failure
// invalidates the whole record. Integer keys it does not know are ignored; a
// negative key is no key the CIP defines and is ignored with them.
//
// Whether each answer counts (the action exists and is still open, the
// credential was registered first) depends on chain state and is not decided
// here.
func Decode(
	md lcommon.TransactionMetadatum,
	requiredSigners []lcommon.Blake2b224,
) (Record, error) {
	fields, err := keyed(md)
	if err != nil {
		return Record{}, err
	}
	for _, k := range []uint64{keyVersion, keyCredential, keyAnswers} {
		if _, ok := fields[k]; !ok {
			return Record{}, malformed("missing map key %d", k)
		}
	}
	version, err := asUint(fields[keyVersion])
	if err != nil {
		return Record{}, fmt.Errorf("%w: version: %w", ErrMalformed, err)
	}
	if version != Version {
		return Record{}, fmt.Errorf("%w %d", ErrUnsupportedVersion, version)
	}
	stake, err := decodeCredential(fields[keyCredential])
	if err != nil {
		return Record{}, err
	}
	items, err := asList(fields[keyAnswers])
	if err != nil {
		return Record{}, fmt.Errorf("%w: answers: %w", ErrMalformed, err)
	}
	if len(items) == 0 {
		return Record{}, malformed("answer list is empty")
	}
	rec := Record{Stake: stake, Answers: make([]Answer, len(items))}
	for i, item := range items {
		a, err := decodeAnswer(item)
		if err != nil {
			return Record{}, fmt.Errorf("answer %d: %w", i, err)
		}
		rec.Answers[i] = a
	}
	if !slices.Contains(requiredSigners, lcommon.Blake2b224(stake)) {
		return Record{}, ErrSignerNotRequired
	}
	return rec, nil
}

func typeName(md lcommon.TransactionMetadatum) string {
	if md == nil {
		return "nothing"
	}
	return md.TypeName()
}

func asUint(md lcommon.TransactionMetadatum) (uint64, error) {
	i, ok := md.(lcommon.MetaInt)
	if !ok || i.Value == nil || !i.Value.IsUint64() {
		return 0, fmt.Errorf("expected unsigned integer, got %s", typeName(md))
	}
	return i.Value.Uint64(), nil
}

func asBytes(md lcommon.TransactionMetadatum, size int) ([]byte, error) {
	b, ok := md.(lcommon.MetaBytes)
	if !ok || len(b.Value) != size {
		return nil, fmt.Errorf("expected %d-byte string, got %s", size, typeName(md))
	}
	return b.Value, nil
}

func asList(md lcommon.TransactionMetadatum) ([]lcommon.TransactionMetadatum, error) {
	l, ok := md.(lcommon.MetaList)
	if !ok {
		return nil, fmt.Errorf("expected list, got %s", typeName(md))
	}
	return l.Items, nil
}

// keyed reads an integer-keyed map, rejecting duplicate and non-integer keys.
func keyed(md lcommon.TransactionMetadatum) (map[uint64]lcommon.TransactionMetadatum, error) {
	m, ok := md.(lcommon.MetaMap)
	if !ok {
		return nil, malformed("expected map, got %s", typeName(md))
	}
	out := make(map[uint64]lcommon.TransactionMetadatum, len(m.Pairs))
	for _, pair := range m.Pairs {
		i, ok := pair.Key.(lcommon.MetaInt)
		if !ok || i.Value == nil {
			return nil, malformed(
				"expected integer map key, got %s",
				typeName(pair.Key),
			)
		}
		if !i.Value.IsUint64() {
			continue
		}
		k := i.Value.Uint64()
		if _, dup := out[k]; dup {
			return nil, malformed("duplicate map key %d", k)
		}
		out[k] = pair.Value
	}
	return out, nil
}

func decodeCredential(md lcommon.TransactionMetadatum) ([hashSize]byte, error) {
	var out [hashSize]byte
	items, err := asList(md)
	if err != nil || len(items) != 2 {
		return out, malformed("credential must be a two-item list")
	}
	tag, err := asUint(items[0])
	if err != nil {
		return out, fmt.Errorf("%w: credential tag: %w", ErrMalformed, err)
	}
	switch tag {
	case credentialKey:
	case credentialScript:
		return out, ErrScriptCredential
	default:
		return out, malformed("unknown credential tag %d", tag)
	}
	hash, err := asBytes(items[1], hashSize)
	if err != nil {
		return out, fmt.Errorf("%w: credential hash: %w", ErrMalformed, err)
	}
	copy(out[:], hash)
	return out, nil
}

func decodeAnswer(md lcommon.TransactionMetadatum) (Answer, error) {
	items, err := asList(md)
	if err != nil || len(items) != 2 {
		return Answer{}, malformed("answer must be a two-item list")
	}
	id, err := decodeActionID(items[0])
	if err != nil {
		return Answer{}, err
	}
	choice, err := asUint(items[1])
	if err != nil {
		return Answer{}, fmt.Errorf("%w: choice: %w", ErrMalformed, err)
	}
	if choice > uint64(Abstain) {
		return Answer{}, malformed("unknown choice %d", choice)
	}
	return Answer{Action: id, Choice: Choice(choice)}, nil
}

func decodeActionID(md lcommon.TransactionMetadatum) (ActionID, error) {
	var id ActionID
	items, err := asList(md)
	if err != nil || len(items) != 2 {
		return id, malformed("governance action id must be a two-item list")
	}
	hash, err := asBytes(items[0], actionSize)
	if err != nil {
		return id, fmt.Errorf("%w: action hash: %w", ErrMalformed, err)
	}
	index, err := asUint(items[1])
	if err != nil {
		return id, fmt.Errorf("%w: action index: %w", ErrMalformed, err)
	}
	if index > 0xffff {
		return id, malformed("action index %d exceeds 16 bits", index)
	}
	copy(id.TxHash[:], hash)
	id.Index = uint16(index)
	return id, nil
}

// String renders an action id as "<tx hash hex>#<index>".
func (id ActionID) String() string {
	return fmt.Sprintf("%x#%d", id.TxHash[:], id.Index)
}
