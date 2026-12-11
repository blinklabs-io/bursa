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

// Command armory-pool is the host side of a pool registration with the USB
// armory signer: it fetches and pins the device keys, has the device witness
// an unsigned transaction body, and has it issue an operational certificate.
// Every device answer is verified before anything is written. Results go to
// stdout, diagnostics to stderr. Like opcert-check it binds its connections
// to the USB network source address.
//
//	armory-pool -identity HEX -profile NAME keys -out-dir DIR [-network preview]
//	armory-pool -identity HEX -profile NAME witness -role pool|stake -tx-file F -out W
//	armory-pool -identity HEX -profile NAME opcert -kes-vkey F -kes-period N -chain-counter N|none -out F
//	armory-pool -identity HEX signlog [-head-seq N -head-hash HEX]
//	armory-pool [-identity HEX] [-host-key F] provision profile|floor|reward|pins|cold|identity|host-key|host-key/revoke < request.json
//	armory-pool [-host-key F] wipe objects|device|profile|signlog < request.json
//	armory-pool [-host-key F] reset
//	armory-pool reward-hex stake_test1...
//	armory-pool pins-request -profile NAME -vrf-key-hash HEX [-metadata-hash HEX -metadata-url URL] [-relay R ...] [-unpinned-relays] -pledge-min N -pledge-max N -cost-max N -margin-max N/D
//	armory-pool address -stake-vkey F [-payment-vkey F] [-type base|reward] [-network preview]
package main

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/blinklabs-io/bursa/armory/device"
	"github.com/blinklabs-io/bursa/armory/signlog"
)

type client struct {
	http *http.Client
	base string
}

// newClient binds connections to source when it is not empty.
func newClient(base, source string) *client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}

	if source != "" {
		dialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP(source)}
	}

	return &client{
		base: strings.TrimRight(base, "/"),
		http: &http.Client{
			Timeout:   30 * time.Second,
			Transport: &http.Transport{DialContext: dialer.DialContext},
		},
	}
}

// postResponse sends req as JSON and returns the bounded response body.
func (c *client) postResponse(path string, req any) ([]byte, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	res, err := c.http.Post(
		c.base+path,
		"application/json",
		bytes.NewReader(body),
	)
	if err != nil {
		return nil, err
	}

	defer res.Body.Close()

	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, err
	}

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf(
			"POST %s: %s: %s",
			path,
			res.Status,
			bytes.TrimSpace(b),
		)
	}

	return b, nil
}

// post sends req as JSON and decodes the JSON answer into resp.
func (c *client) post(path string, req, resp any) error {
	b, err := c.postResponse(path, req)
	if err != nil {
		return err
	}

	return json.Unmarshal(b, resp)
}

// session is a device connection with the pinned identity.
type session struct {
	c        *client
	identity ed25519.PublicKey
	profile  string
	// hostKey authenticates signing requests when set
	hostKey crypto.Signer
}

func randomNonce() ([]byte, error) {
	n := make([]byte, 32)
	_, err := rand.Read(n)

	return n, err
}

// inventory fetches the profile's keys and verifies their attestation.
func (s *session) inventory() (map[string]ed25519.PublicKey, error) {
	nonce, err := randomNonce()
	if err != nil {
		return nil, err
	}

	var inv device.Inventory

	req := device.InventoryRequest{Nonce: nonce, Profile: s.profile}

	// a single-scope image answers an unauthenticated request; a multi image
	// refuses it, and then the host key of the profile's scope signs it
	if err = s.c.post("/v1/inventory", req, &inv); err != nil {
		if s.hostKey == nil {
			return nil, err
		}

		var ch device.ChallengeResponse

		if cerr := s.c.post("/v1/challenge", struct{}{}, &ch); cerr != nil {
			return nil, fmt.Errorf("%w; challenge: %w", err, cerr)
		}

		req.Challenge = ch.Challenge
		if req.HostKey, err = device.HostPublicKey(s.hostKey); err != nil {
			return nil, err
		}

		req.HostSignature, err = device.SignHost(
			s.hostKey,
			device.InventoryRequestBinding(req),
		)
		if err != nil {
			return nil, err
		}

		inv = device.Inventory{}

		if err = s.c.post("/v1/inventory", req, &inv); err != nil {
			return nil, err
		}
	}

	return verifyInventory(s.identity, nonce, s.profile, inv)
}

func (s *session) keys(outDir, network string, out io.Writer) error {
	netID, err := networkID(network)
	if err != nil {
		return err
	}

	keys, err := s.inventory()
	if err != nil {
		return err
	}

	pool, owner := keys["pool"], keys["stake"]

	if err = os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}

	for _, f := range []struct {
		name, typ, desc string
		pub             []byte
	}{
		{"pool-cold.vkey", poolVkeyType, poolVkeyDesc, pool},
		{"owner.vkey", stakeVkeyType, stakeVkeyDesc, owner},
	} {
		if err = os.WriteFile(filepath.Join(outDir, f.name), marshalEnvelope(f.typ, f.desc, vkeyCBOR(f.pub)), 0o600); err != nil {
			return err
		}
	}

	poolID := hash224(pool)

	poolBech, err := toBech32("pool", poolID[:])
	if err != nil {
		return err
	}

	vk, err := toBech32("stake_vk", owner)
	if err != nil {
		return err
	}

	reward, err := rewardAddress(netID, owner)
	if err != nil {
		return err
	}

	fmt.Fprintf(out, "pool id hex %x\n", poolID)
	fmt.Fprintf(out, "pool id bech32 %s\n", poolBech)
	fmt.Fprintf(out, "owner key hash %s\n", hexHash(owner))
	fmt.Fprintf(out, "owner stake_vk %s\n", vk)
	fmt.Fprintf(out, "owner reward address %s\n", reward)

	return nil
}

func (s *session) witness(role, txFile, outFile string, out io.Writer) error {
	if role != "pool" && role != "stake" {
		return fmt.Errorf("unknown role %q (pool or stake)", role)
	}

	data, err := os.ReadFile(txFile)
	if err != nil {
		return err
	}

	tx, err := readTx(data)
	if err != nil {
		return err
	}

	body, err := txBody(tx)
	if err != nil {
		return err
	}

	keys, err := s.inventory()
	if err != nil {
		return err
	}

	nonce, err := randomNonce()
	if err != nil {
		return err
	}

	pub := keys[role]
	req := txBodyRequest(s.profile, role, pub, nonce, body)

	var resp device.SignResponse

	if err = s.sign(req, &resp); err != nil {
		return err
	}

	wit, err := checkTxBody(req, resp, pub)
	if err != nil {
		return err
	}

	if err = os.WriteFile(outFile, marshalEnvelope(witnessType, witnessDesc, wit), 0o600); err != nil {
		return err
	}

	// the request negotiated device.ProtocolSummary, so the summary is covered
	// by the binding signature checked above
	if resp.Summary != "" {
		_, err = fmt.Fprintf(out, "device signed: %s\n", resp.Summary)
	}

	return err
}

func (s *session) opcert(
	kesFile string,
	period uint64,
	chainArg, outFile string,
	out io.Writer,
) error {
	var chain uint64

	if chainArg != "none" {
		var err error

		if chain, err = strconv.ParseUint(chainArg, 10, 64); err != nil {
			return fmt.Errorf(
				"invalid -chain-counter %q (a number or none)",
				chainArg,
			)
		}
	}

	data, err := os.ReadFile(kesFile)
	if err != nil {
		return err
	}

	_, raw, err := readEnvelope(data)
	if err != nil {
		return err
	}

	if len(raw) != 34 || raw[0] != 0x58 || raw[1] != 0x20 {
		return errors.New("-kes-vkey cborHex is not a 32-byte key")
	}

	kes := raw[2:]

	keys, err := s.inventory()
	if err != nil {
		return err
	}

	nonce, err := randomNonce()
	if err != nil {
		return err
	}

	pub := keys["pool"]
	req := opCertRequest(s.profile, pub, nonce, kes, chain, period)

	var resp device.SignResponse

	if err = s.sign(req, &resp); err != nil {
		return err
	}

	cert, issue, err := checkOpCert(req, resp, pub, chain, period)
	if err != nil {
		return err
	}

	if err = os.WriteFile(outFile, marshalOpCertEnvelope(cert), 0o600); err != nil {
		return err
	}

	fmt.Fprintf(out, "issue counter %d\n", issue)

	return nil
}

func address(paymentFile, stakeFile, typ, network string, out io.Writer) error {
	netID, err := networkID(network)
	if err != nil {
		return err
	}

	data, err := os.ReadFile(stakeFile)
	if err != nil {
		return err
	}

	stake, err := readVkey(data, stakeVkeyType)
	if err != nil {
		return fmt.Errorf("-stake-vkey: %w", err)
	}

	var addr string

	switch typ {
	case "reward":
		addr, err = rewardAddress(netID, stake)
	case "base":
		if data, err = os.ReadFile(paymentFile); err != nil {
			return err
		}

		var payment ed25519.PublicKey

		if payment, err = readVkey(data, paymentVkeyType); err != nil {
			return fmt.Errorf("-payment-vkey: %w", err)
		}

		addr, err = baseAddress(netID, payment, stake)
	default:
		return fmt.Errorf("unknown -type %q (base or reward)", typ)
	}

	if err != nil {
		return err
	}

	fmt.Fprintln(out, addr)

	return nil
}

func run(args []string, stdout io.Writer) error {
	return runIO(args, os.Stdin, stdout)
}

func runIO(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("armory-pool", flag.ContinueOnError)
	base := fs.String("signer", "http://10.0.0.1", "armory-signer URL")
	source := fs.String(
		"source",
		"10.0.0.2",
		"local source address on the USB network",
	)
	identityHex := fs.String(
		"identity",
		"",
		"device identity public key (hex), pinned",
	)
	profileName := fs.String(
		"profile",
		"",
		"device profile holding the pool keys",
	)
	hostKeyFile := fs.String(
		"host-key",
		"",
		"host signing key file authenticating signing requests",
	)
	hostKeyDir := fs.String(
		"host-key-dir",
		"",
		"directory of host signing keys, one <scope>.key per scope; the key of the profile's scope signs",
	)
	scopeFlag := fs.String(
		"scope",
		"",
		"scope of the host key to pick from -host-key-dir when the profile does not name it; "+scopeHelp(),
	)

	if err := fs.Parse(args); err != nil {
		return err
	}

	if fs.NArg() == 0 {
		return errors.New(
			"subcommand required: keys, witness, opcert, signlog, provision, wipe, reward-hex, pins-request, address, host-key",
		)
	}

	sub, rest := fs.Arg(0), fs.Args()[1:]
	sf := flag.NewFlagSet(sub, flag.ContinueOnError)

	profileOptional := false

	connect := func() (*session, error) {
		id, err := hex.DecodeString(*identityHex)
		if err != nil || len(id) != ed25519.PublicKeySize {
			return nil, errors.New(
				"-identity must be the 32-byte identity public key in hex",
			)
		}

		if *profileName == "" && !profileOptional {
			return nil, errors.New("-profile is required")
		}

		s := &session{
			c:        newClient(*base, *source),
			identity: id,
			profile:  *profileName,
		}

		switch {
		case *hostKeyFile != "" && *hostKeyDir != "":
			return nil, errors.New("-host-key and -host-key-dir are exclusive")
		case *hostKeyFile != "":
			if s.hostKey, err = readHostKey(*hostKeyFile); err != nil {
				return nil, err
			}
		case *hostKeyDir != "":
			scope := *scopeFlag
			if scope == "" && *profileName != "" {
				scope = profileScope(*profileName)
			}

			file, err := scopedHostKeyFile(*hostKeyDir, scope)
			if err != nil {
				return nil, err
			}

			if s.hostKey, err = readHostKey(file); err != nil {
				return nil, err
			}
		}

		return s, nil
	}

	switch sub {
	case "keys":
		outDir := sf.String(
			"out-dir",
			"",
			"directory for pool-cold.vkey and owner.vkey",
		)
		network := sf.String(
			"network",
			"preview",
			"network for the reward address",
		)

		if err := sf.Parse(rest); err != nil {
			return err
		}

		if *outDir == "" {
			return errors.New("-out-dir is required")
		}

		s, err := connect()
		if err != nil {
			return err
		}

		return s.keys(*outDir, *network, stdout)
	case "witness":
		role := sf.String("role", "", "pool or stake")
		txFile := sf.String("tx-file", "", "unsigned transaction envelope")
		out := sf.String("out", "", "witness file to write")

		if err := sf.Parse(rest); err != nil {
			return err
		}

		if *txFile == "" || *out == "" {
			return errors.New("-tx-file and -out are required")
		}

		s, err := connect()
		if err != nil {
			return err
		}

		return s.witness(*role, *txFile, *out, stdout)
	case "opcert":
		kes := sf.String("kes-vkey", "", "KES verification key envelope")
		period := sf.Uint64("kes-period", 0, "KES period")
		chain := sf.String(
			"chain-counter",
			"",
			"pool's on-chain opcert counter, or none",
		)
		out := sf.String("out", "", "certificate file to write")

		if err := sf.Parse(rest); err != nil {
			return err
		}

		if *kes == "" || *chain == "" || *out == "" {
			return errors.New("-kes-vkey, -chain-counter and -out are required")
		}

		s, err := connect()
		if err != nil {
			return err
		}

		return s.opcert(*kes, *period, *chain, *out, stdout)
	case "signlog":
		seq := sf.Int64("head-seq", -1, "expected number of the latest entry")
		hash := sf.String(
			"head-hash",
			"",
			"expected hash of the latest entry (hex)",
		)

		if err := sf.Parse(rest); err != nil {
			return err
		}

		// parsing stops at the first argument; flags after it would be ignored
		if sf.NArg() > 0 {
			return fmt.Errorf("unexpected argument %q", sf.Arg(0))
		}

		var wantHash []byte

		if *seq != -1 || *hash != "" {
			var err error

			if wantHash, err = hex.DecodeString(*hash); err != nil ||
				len(wantHash) != signlog.HashSize ||
				*seq < 0 {
				return errors.New(
					"-head-seq and a 32-byte hex -head-hash must be given together",
				)
			}
		}

		// the log is the device's, not a profile's
		profileOptional = true

		s, err := connect()
		if err != nil {
			return err
		}

		return s.signLog(*seq, wantHash, stdout)
	case "host-key":
		out := sf.String("out", "", "host signing key file to create")
		hostAlg := sf.String(
			"algorithm",
			algEd25519,
			"host key algorithm: "+algEd25519+" or "+algMLDSA65,
		)
		hostScope := sf.String(
			"scope",
			"",
			"scope the key is registered for on a multi image; without it the printed request names none, as single-scope images take it; "+scopeHelp(),
		)

		if err := sf.Parse(rest); err != nil {
			return err
		}

		if *out == "" {
			return errors.New("-out is required")
		}

		return newHostKey(*out, *hostScope, *hostAlg, stdout)
	case "provision", "wipe", "reset":
		hk := sf.String(
			"host-key",
			*hostKeyFile,
			"host signing key file authenticating the request",
		)

		if err := sf.Parse(rest); err != nil {
			return err
		}

		if sub == "reset" && sf.NArg() != 0 {
			return errors.New("usage: reset [-host-key FILE]")
		}
		if sub != "reset" && sf.NArg() != 1 {
			return fmt.Errorf(
				"usage: %s [-host-key FILE] <route> < request.json",
				sub,
			)
		}

		route := device.RouteReset
		if sub != "reset" {
			route = "/" + sub + "/" + sf.Arg(0)
		}
		c := newClient(*base, *source)

		var channel *device.AdminChannel
		var err error
		if device.AdminRouteContainsSecrets(route) {
			identity, decodeErr := hex.DecodeString(*identityHex)
			if decodeErr != nil || len(identity) != ed25519.PublicKeySize {
				return errors.New(
					"-identity must be the 32-byte identity public key in hex for private-key provisioning",
				)
			}
			channel, err = authenticateDevice(
				c,
				ed25519.PublicKey(identity),
				route,
			)
			if err != nil {
				return err
			}
		}

		requestInput := stdin
		if sub == "reset" {
			requestInput = bytes.NewReader(nil)
		}
		file, in, err := adminKeyFile(
			route,
			*hk,
			*hostKeyDir,
			*scopeFlag,
			requestInput,
		)
		if err != nil {
			return err
		}

		return adminRequest(
			c,
			route,
			file,
			channel,
			in,
			stdout,
		)
	case "reward-hex":
		if len(rest) != 1 {
			return errors.New("usage: reward-hex <stake_test1...>")
		}

		h, err := rewardHex(rest[0])
		if err != nil {
			return err
		}

		fmt.Fprintln(stdout, h)

		return nil
	case "pins-request":
		return pinsRequest(rest, stdout)
	case "address":
		payment := sf.String(
			"payment-vkey",
			"",
			"payment verification key envelope",
		)
		stake := sf.String("stake-vkey", "", "stake verification key envelope")
		typ := sf.String("type", "base", "base or reward")
		network := sf.String(
			"network",
			"preview",
			"preview, preprod, testnet or mainnet",
		)

		if err := sf.Parse(rest); err != nil {
			return err
		}

		return address(*payment, *stake, *typ, *network, stdout)
	}

	return fmt.Errorf("unknown subcommand %q", sub)
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "armory-pool:", err)
		os.Exit(1)
	}
}
