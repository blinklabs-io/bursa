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

package sops

import (
	"bytes"
	"io"
	"log/slog"
	"testing"

	"filippo.io/age"
	"github.com/blinklabs-io/bursa/internal/config"
	"github.com/getsops/sops/v3/gcpkms"
	"github.com/getsops/sops/v3/kms"
	"github.com/stretchr/testify/require"
)

func TestMasterKeysRejectsEmptyConfig(t *testing.T) {
	t.Parallel()
	keys, err := masterKeys(&config.Config{}, discardLogger())
	require.ErrorIs(t, err, ErrNoMasterKey)
	require.Empty(t, keys)
}

func TestMasterKeysRejectsMalformedResources(t *testing.T) {
	t.Parallel()
	for name, cfg := range map[string]config.Config{
		"kms arn not an arn":    {Aws: config.AwsConfig{KMSKeyARN: "alias/foo"}},
		"kms arn wrong service": {Aws: config.AwsConfig{KMSKeyARN: "arn:aws:s3:::bucket"}},
		"age recipient":         {Age: config.AgeConfig{Recipients: "not-a-recipient"}},
		"age blank entry":       {Age: config.AgeConfig{Recipients: " , "}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := masterKeys(&cfg, discardLogger())
			require.Error(t, err)
			require.NotErrorIs(t, err, ErrNoMasterKey)
		})
	}
}

func TestMasterKeysCombinesConfiguredResources(t *testing.T) {
	t.Parallel()
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	keys, err := masterKeys(&config.Config{
		Google: config.GoogleConfig{
			ResourceId: "projects/p/locations/l/keyRings/r/cryptoKeys/k",
		},
		Aws: config.AwsConfig{
			KMSKeyARN: "arn:aws:kms:us-east-1:123456789012:key/abcd",
		},
		Age: config.AgeConfig{Recipients: id.Recipient().String()},
	}, discardLogger())
	require.NoError(t, err)
	require.Len(t, keys, 3)
}

func TestEncryptDecryptWithAgeRecipient(t *testing.T) {
	// Not t.Parallel: Encrypt reads the process-global config and Decrypt
	// reads SOPS_AGE_KEY from the process environment.
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	cfg := config.GetConfig()
	previous := cfg.Age.Recipients
	cfg.Age.Recipients = id.Recipient().String()
	t.Cleanup(func() { cfg.Age.Recipients = previous })
	t.Setenv("SOPS_AGE_KEY", id.String())

	plain := []byte(`{"mnemonic":"seed words"}`)
	enc, err := Encrypt(plain)
	require.NoError(t, err)
	require.NotContains(t, string(enc), "seed words")
	require.Contains(t, string(enc), id.Recipient().String())

	dec, err := Decrypt(enc)
	require.NoError(t, err)
	require.JSONEq(t, string(plain), string(dec))
}

func TestEncryptWithoutMasterKeyFailsBeforeBuildingTree(t *testing.T) {
	// Not t.Parallel: Encrypt reads the process-global config.
	cfg := config.GetConfig()
	saved := *cfg
	cfg.Google.ResourceId = ""
	cfg.Aws.KMSKeyARN = ""
	cfg.Age.Recipients = ""
	t.Cleanup(func() { *cfg = saved })

	_, err := Encrypt([]byte(`{"a":"b"}`))
	require.ErrorIs(t, err, ErrNoMasterKey)
}

func TestMasterKeysRejectsMalformedGoogleResourceID(t *testing.T) {
	t.Parallel()
	for _, id := range []string{
		"projects/p/keyRings/r/cryptoKeys/k",
		"projects/p/locations/l/keyRings/r/cryptoKeys/k,",
	} {
		_, err := masterKeys(&config.Config{
			Google: config.GoogleConfig{ResourceId: id},
		}, discardLogger())
		require.Error(t, err, id)
		require.NotErrorIs(t, err, ErrNoMasterKey)
	}
}

func TestMasterKeysTrimsEachEntry(t *testing.T) {
	t.Parallel()
	const (
		gcpID  = "projects/p/locations/l/keyRings/r/cryptoKeys/k"
		kmsArn = "arn:aws:kms:us-east-1:123456789012:key/abcd"
	)
	keys, err := masterKeys(&config.Config{
		Google: config.GoogleConfig{ResourceId: "\t" + gcpID + "\n"},
		Aws:    config.AwsConfig{KMSKeyARN: "\t" + kmsArn + "\n"},
	}, discardLogger())
	require.NoError(t, err)
	require.Len(t, keys, 2)
	gk, ok := keys[0].(*gcpkms.MasterKey)
	require.True(t, ok, "got %T", keys[0])
	require.Equal(t, gcpID, gk.ResourceID)
	ak, ok := keys[1].(*kms.MasterKey)
	require.True(t, ok, "got %T", keys[1])
	require.Equal(t, kmsArn, ak.Arn)
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func captureLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, nil)), &buf
}

func TestEncryptDecryptWithHybridAgeRecipient(t *testing.T) {
	// Not t.Parallel: Decrypt reads SOPS_AGE_KEY from the process
	// environment.
	id, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	recipient := id.Recipient().String()
	require.Contains(t, recipient, "age1pq1")
	t.Setenv("SOPS_AGE_KEY", id.String())

	plain := []byte(`{"mnemonic":"seed words"}`)
	enc, err := EncryptWithConfig(
		plain,
		&config.Config{Age: config.AgeConfig{Recipients: recipient}},
	)
	require.NoError(t, err)
	require.NotContains(t, string(enc), "seed words")
	require.Contains(t, string(enc), recipient)

	dec, err := Decrypt(enc)
	require.NoError(t, err)
	require.JSONEq(t, string(plain), string(dec))
}

func TestMasterKeysWarnsOnClassicalAgeRecipient(t *testing.T) {
	t.Parallel()
	classical, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	hybrid, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	classicalRecipient := classical.Recipient().String()
	hybridRecipient := hybrid.Recipient().String()

	logger, buf := captureLogger()
	keys, err := masterKeys(&config.Config{
		Age: config.AgeConfig{
			Recipients: classicalRecipient + ", " + hybridRecipient,
		},
	}, logger)
	require.NoError(t, err)
	require.Len(t, keys, 2, "classical recipients stay accepted")
	out := buf.String()
	require.Contains(t, out, "level=WARN")
	require.Contains(t, out, classicalRecipient)
	require.NotContains(t, out, hybridRecipient)
}

func TestMasterKeysDoesNotWarnOnHybridAgeRecipient(t *testing.T) {
	t.Parallel()
	hybrid, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	logger, buf := captureLogger()
	_, err = masterKeys(&config.Config{
		Age: config.AgeConfig{Recipients: hybrid.Recipient().String()},
	}, logger)
	require.NoError(t, err)
	require.Empty(t, buf.String())
}

func TestMasterKeysDoesNotWarnOnMalformedAgeRecipient(t *testing.T) {
	t.Parallel()
	logger, buf := captureLogger()
	_, err := masterKeys(&config.Config{
		Age: config.AgeConfig{Recipients: "age1notarecipient"},
	}, logger)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrNoMasterKey)
	require.Empty(t, buf.String(), "a rejected recipient is not reported as classical")
}

func TestMasterKeysWarnsOncePerClassicalRecipient(t *testing.T) {
	t.Parallel()
	// A fresh recipient keeps the process-wide record of reported recipients
	// from interfering with other tests.
	classical, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	cfg := &config.Config{
		Age: config.AgeConfig{Recipients: classical.Recipient().String()},
	}

	first, firstBuf := captureLogger()
	_, err = masterKeys(cfg, first)
	require.NoError(t, err)
	require.Contains(t, firstBuf.String(), "level=WARN")

	second, secondBuf := captureLogger()
	_, err = masterKeys(cfg, second)
	require.NoError(t, err)
	require.Empty(t, secondBuf.String(), "recipient reported twice")
}

func TestMasterKeysRequirePostQuantumRefusesClassicalRecipient(t *testing.T) {
	t.Parallel()
	classical, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	hybrid, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	mixed := classical.Recipient().String() + "," + hybrid.Recipient().String()

	_, err = masterKeys(&config.Config{
		Age: config.AgeConfig{Recipients: mixed, RequirePostQuantum: true},
	}, discardLogger())
	require.ErrorContains(t, err, "age.require_post_quantum")
	require.ErrorContains(t, err, classical.Recipient().String())

	_, err = EncryptWithConfig([]byte(`{"a":"b"}`), &config.Config{
		Age: config.AgeConfig{Recipients: mixed, RequirePostQuantum: true},
	})
	require.ErrorContains(t, err, "age.require_post_quantum")

	keys, err := masterKeys(&config.Config{
		Age: config.AgeConfig{
			Recipients:         hybrid.Recipient().String(),
			RequirePostQuantum: true,
		},
	}, discardLogger())
	require.NoError(t, err)
	require.Len(t, keys, 1)

	// A newline inside one comma-separated entry must not let a classical
	// recipient follow a hybrid one.
	_, err = masterKeys(&config.Config{
		Age: config.AgeConfig{
			Recipients: hybrid.Recipient().String() + "\n" +
				classical.Recipient().String(),
			RequirePostQuantum: true,
		},
	}, discardLogger())
	require.Error(t, err)

	// Default: a classical recipient is still accepted.
	keys, err = masterKeys(&config.Config{
		Age: config.AgeConfig{Recipients: mixed},
	}, discardLogger())
	require.NoError(t, err)
	require.Len(t, keys, 2)
}
