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
	"encoding/json"

	"github.com/blinklabs-io/bursa"
)

// RunAddressList prints `count` derived addresses as JSON.
func RunAddressList(
	mnemonic, mnemonicFile, password, network string,
	account, start, count uint32,
) error {
	m, err := resolveMnemonic(mnemonic, mnemonicFile)
	if err != nil {
		return err
	}
	addrs, err := bursa.EnumerateAddresses(
		m,
		password,
		network,
		account,
		start,
		count,
	)
	if err != nil {
		return err
	}
	out, err := json.MarshalIndent(addrs, "", "  ")
	if err != nil {
		return err
	}
	if err := printlnStdout(string(out)); err != nil {
		return err
	}
	return nil
}
