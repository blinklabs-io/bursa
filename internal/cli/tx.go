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

package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/bursa/internal/txbuilder"
	lcommon "github.com/blinklabs-io/gouroboros/ledger/common"
	"github.com/blinklabs-io/gouroboros/protocol/localtxsubmission"
)

// readTxFile reads a transaction file and resolves its era from era (the
// --era flag), its envelope type, or unambiguous CBOR.
func readTxFile(path, era string) ([]byte, uint, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to read %q: %w", path, err)
	}
	txBytes, txType, err := bursa.ReadTxInput(data, era)
	if errors.Is(err, bursa.ErrAmbiguousTxEra) {
		return nil, 0, fmt.Errorf(
			"%w; pass --era or an era-typed envelope such as \"Tx ConwayEra\"",
			err,
		)
	}
	return txBytes, txType, err
}

func RunTxSign(
	txFile string,
	signingKeyFiles []string,
	outFile, era string,
) error {
	txBytes, txType, err := readTxFile(txFile, era)
	if err != nil {
		return err
	}
	if len(signingKeyFiles) == 0 {
		return errors.New("at least one --signing-key-file is required")
	}
	signers := make([]*bursa.LoadedKey, 0, len(signingKeyFiles))
	for _, p := range signingKeyFiles {
		lk, err := bursa.LoadSecretKeyFromFile(p)
		if err != nil {
			return err
		}
		signers = append(signers, lk)
	}
	signed, err := bursa.SignTransactionForEra(txBytes, txType, signers)
	if err != nil {
		return err
	}
	envType, _ := bursa.TxEnvelopeTypes(txType)
	out, err := bursa.WriteCborEnvelope(
		envType,
		"Signed transaction",
		signed,
		outFile,
	)
	if err != nil {
		return err
	}
	if outFile == "" {
		if err := printStdout(out); err != nil {
			return err
		}
	}
	return nil
}

func RunTxWitness(txFile, signingKeyFile, outFile, era string) error {
	txBytes, txType, err := readTxFile(txFile, era)
	if err != nil {
		return err
	}
	lk, err := bursa.LoadSecretKeyFromFile(signingKeyFile)
	if err != nil {
		return err
	}
	wit, err := bursa.WitnessTransaction(txBytes, lk)
	if err != nil {
		return err
	}
	witCbor, err := bursa.EncodeWitness(wit)
	if err != nil {
		return err
	}
	_, envType := bursa.TxEnvelopeTypes(txType)
	out, err := bursa.WriteCborEnvelope(
		envType,
		"Detached vkey witness",
		witCbor,
		outFile,
	)
	if err != nil {
		return err
	}
	if outFile == "" {
		if err := printStdout(out); err != nil {
			return err
		}
	}
	return nil
}

func RunTxAssemble(
	txFile string,
	witnessFiles []string,
	outFile, era string,
) error {
	txBytes, txType, err := readTxFile(txFile, era)
	if err != nil {
		return err
	}
	if len(witnessFiles) == 0 {
		return errors.New("at least one --witness-file is required")
	}
	wits := make([]lcommon.VkeyWitness, 0, len(witnessFiles))
	for _, p := range witnessFiles {
		raw, err := bursa.ReadCborInputFile(p)
		if err != nil {
			return err
		}
		w, err := bursa.DecodeWitness(raw)
		if err != nil {
			return err
		}
		wits = append(wits, w)
	}
	signed, err := bursa.AssembleTransactionForEra(txBytes, txType, wits)
	if err != nil {
		return err
	}
	envType, _ := bursa.TxEnvelopeTypes(txType)
	out, err := bursa.WriteCborEnvelope(
		envType,
		"Assembled signed transaction",
		signed,
		outFile,
	)
	if err != nil {
		return err
	}
	if outFile == "" {
		if err := printStdout(out); err != nil {
			return err
		}
	}
	return nil
}

func RunTxId(txFile string) error {
	txBytes, err := bursa.ReadCborInputFile(txFile)
	if err != nil {
		return err
	}
	id, err := bursa.TransactionID(txBytes)
	if err != nil {
		return err
	}
	if err := printlnStdout(id); err != nil {
		return err
	}
	return nil
}

func RunTxDecode(
	txFile, protocolParamsFile string,
	witnessCount, byronWitnessCount uint,
) error {
	txBytes, err := bursa.ReadCborInputFile(txFile)
	if err != nil {
		return err
	}
	insp, err := bursa.InspectTransaction(txBytes)
	if err != nil {
		return err
	}
	type decodeOut struct {
		*bursa.TxInspection
		MinFee     *uint64 `json:"min_fee,omitempty"`
		MinFeeNote string  `json:"min_fee_note,omitempty"`
	}
	out := decodeOut{TxInspection: insp}
	if protocolParamsFile != "" {
		raw, err := os.ReadFile(protocolParamsFile)
		if err != nil {
			return err
		}
		params, err := bursa.ParseProtocolParams(raw)
		if err != nil {
			return err
		}
		estimatedSize, err := bursa.EstimateWitnessedTxSize(
			txBytes,
			witnessCount,
			byronWitnessCount,
		)
		if err != nil {
			return fmt.Errorf("calculate minimum fee: %w", err)
		}
		fee, err := bursa.MinFee(estimatedSize, params)
		if err != nil {
			return fmt.Errorf("calculate minimum fee: %w", err)
		}
		out.MinFee = &fee
		out.MinFeeNote = "Minimum fee for the transaction as decoded."
		if witnessCount > 0 || byronWitnessCount > 0 {
			out.MinFeeNote = fmt.Sprintf(
				"Minimum fee for the transaction as decoded, adjusted for %d additional vkey witnesses and %d additional bootstrap witnesses.",
				witnessCount,
				byronWitnessCount,
			)
		}
	}
	enc, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	if err := printlnStdout(string(enc)); err != nil {
		return err
	}
	return nil
}

// PoolVoteFlags are the tx build flags for a stake pool governance vote.
type PoolVoteFlags struct {
	PoolID     string
	GovAction  string // <tx id hex>#<index>
	Vote       string // yes, no or abstain
	AnchorURL  string
	AnchorHash string
}

// poolVote validates the vote flags. It returns nil when none is set.
func (f PoolVoteFlags) poolVote() (*txbuilder.PoolVote, error) {
	if f == (PoolVoteFlags{}) {
		return nil, nil
	}
	if f.PoolID == "" || f.GovAction == "" || f.Vote == "" {
		return nil, errors.New(
			"a vote needs --vote-pool-id, --vote-gov-action and --vote",
		)
	}
	keyHash, err := parsePoolID(f.PoolID)
	if err != nil {
		return nil, fmt.Errorf("--vote-pool-id: %w", err)
	}
	pv := &txbuilder.PoolVote{}
	copy(pv.PoolKeyHash[:], keyHash)
	txID, idx, ok := strings.Cut(f.GovAction, "#")
	if !ok {
		return nil, errors.New("--vote-gov-action: expected <tx id>#<index>")
	}
	txIDBytes, err := hex.DecodeString(txID)
	if err != nil || len(txIDBytes) != len(pv.ActionTxId) {
		return nil, errors.New("--vote-gov-action: tx id must be 32 bytes hex")
	}
	copy(pv.ActionTxId[:], txIDBytes)
	index, err := strconv.ParseUint(idx, 10, 16)
	if err != nil {
		return nil, fmt.Errorf(
			"--vote-gov-action: index must be 0 to %d",
			lcommon.MaxGovActionIdx,
		)
	}
	pv.ActionIndex = uint32(index)
	switch strings.ToLower(f.Vote) {
	case "yes":
		pv.Vote = lcommon.GovVoteYes
	case "no":
		pv.Vote = lcommon.GovVoteNo
	case "abstain":
		pv.Vote = lcommon.GovVoteAbstain
	default:
		return nil, fmt.Errorf("--vote: %q is not yes, no or abstain", f.Vote)
	}
	if (f.AnchorURL == "") != (f.AnchorHash == "") {
		return nil, errors.New(
			"--vote-anchor-url and --vote-anchor-hash go together",
		)
	}
	if f.AnchorURL != "" {
		hash, err := hex.DecodeString(f.AnchorHash)
		if err != nil {
			return nil, fmt.Errorf("--vote-anchor-hash: %w", err)
		}
		anchor, err := lcommon.NewGovAnchor(f.AnchorURL, hash)
		if err != nil {
			return nil, fmt.Errorf("--vote-anchor-url: %w", err)
		}
		pv.Anchor = &anchor
	}
	return pv, nil
}

func RunTxBuild(
	socketPath, network, changeAddress string,
	certificateFiles []string,
	witnessCount uint,
	outFile string,
	ttlMargin, maxFee uint64,
	timeoutSeconds int64,
	voteFlags PoolVoteFlags,
	pqWitnessVkeyFiles []string,
) error {
	if ttlMargin == 0 {
		return errors.New("--ttl-margin must be at least 1")
	}
	vote, err := voteFlags.poolVote()
	if err != nil {
		return err
	}
	var pqVkeys [][]byte
	for _, f := range pqWitnessVkeyFiles {
		kf, obj, err := pqVerificationKeyObject(f)
		if err != nil {
			return err
		}
		if strings.HasPrefix(kf.Type, "VrfVerificationKeyPQ_") {
			return fmt.Errorf("%s is a VRF key, which does not sign", f)
		}
		pqVkeys = append(pqVkeys, obj)
	}
	ctx := context.Background()
	var cancel context.CancelFunc
	if timeoutSeconds > 0 {
		ctx, cancel = context.WithTimeout(
			ctx,
			time.Duration(timeoutSeconds)*time.Second,
		)
		defer cancel()
	} else {
		ctx, cancel = context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
	}
	chain := txbuilder.NewN2C(socketPath, network)
	if err := chain.Open(ctx); err != nil {
		return err
	}
	defer chain.Close(ctx)
	built, err := txbuilder.Build(ctx, chain, txbuilder.BuildOptions{
		ChangeAddress:    changeAddress,
		CertificateFiles: certificateFiles,
		WitnessCount:     witnessCount,
		TTLMargin:        ttlMargin,
		MaxFee:           maxFee,
		Vote:             vote,
		PQWitnessVkeys:   pqVkeys,
	})
	if err != nil {
		return err
	}
	for _, w := range built.RequiredWitnesses {
		fmt.Fprintf(os.Stderr, "%s %x\n", w.Role, w.Hash)
	}
	out, err := bursa.WriteCborEnvelope(
		built.TxEnvelopeType,
		"Unwitnessed Tx",
		built.TxCBOR,
		outFile,
	)
	if err != nil {
		return err
	}
	if outFile == "" {
		if err := printStdout(out); err != nil {
			return err
		}
	}
	return nil
}

func RunTxSubmit(
	socketPath, network, txFile string,
	timeoutSeconds int64,
) error {
	ctx := context.Background()
	var cancel context.CancelFunc
	if timeoutSeconds > 0 {
		ctx, cancel = context.WithTimeout(
			ctx,
			time.Duration(timeoutSeconds)*time.Second,
		)
		defer cancel()
	} else {
		ctx, cancel = context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
	}
	return submitTx(
		ctx,
		txbuilder.NewN2C(socketPath, network),
		txFile,
		os.Stdout,
	)
}

// submitTx submits the transaction in txFile and prints its id. A rejection
// is returned with the node's reason.
func submitTx(
	ctx context.Context,
	chain txbuilder.Chain,
	txFile string,
	w io.Writer,
) error {
	txBytes, err := bursa.ReadCborInputFile(txFile)
	if err != nil {
		return err
	}
	id, err := bursa.TransactionID(txBytes)
	if err != nil {
		return err
	}
	if err := chain.SubmitTx(ctx, txBytes); err != nil {
		var rejected localtxsubmission.TransactionRejectedError
		if errors.As(err, &rejected) {
			if rejected.Reason != nil {
				return fmt.Errorf(
					"node rejected transaction %s: %w",
					id,
					rejected.Reason,
				)
			}
			return fmt.Errorf("node rejected transaction %s: %w", id, err)
		}
		// Anything else (a dropped connection, a timeout) leaves the outcome
		// unknown: the node may have accepted the transaction.
		return fmt.Errorf(
			"submitting transaction %s failed; it may have reached the node: %w",
			id,
			err,
		)
	}
	_, err = fmt.Fprintln(w, id)
	return err
}
