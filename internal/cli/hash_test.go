// Copyright 2025 Blink Labs Software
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
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blinklabs-io/bursa/internal/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// captureStdout captures stdout during the execution of a function

// captureStdoutLastLine returns only the final line written to stdout.
//
// internal/logging binds whatever os.Stdout is at the time into its slog
// handler on the first GetLogger() call and keeps it for the life of the
// process. When one of these tests is the first to reach that call - which is
// what happens under a -run filter or a test shard rather than a full package
// run - the handler binds the pipe that captureStdout installed, so the
// command's log line is captured alongside the value under test. The payload
// these tests assert on is always the last line printed.
func captureStdoutLastLine(t *testing.T, f func()) string {
	t.Helper()
	out := captureStdout(t, f)
	if idx := strings.LastIndexByte(out, '\n'); idx >= 0 {
		return out[idx+1:]
	}
	return out
}

func captureStdout(t *testing.T, f func()) (out string) {
	t.Helper()

	old := os.Stdout
	r, w, err := os.Pipe()
	require.NoError(t, err)

	os.Stdout = w

	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(&buf, r)
		close(done)
	}()

	defer func() {
		os.Stdout = old
		_ = w.Close()
		<-done
		_ = r.Close()
		out = strings.TrimSpace(buf.String())
		if rec := recover(); rec != nil {
			panic(rec)
		}
	}()

	f()
	return out
}

func TestRunHashMetadata(t *testing.T) {
	// Create a temporary directory for test files
	tempDir, err := os.MkdirTemp("", "bursa-hash-test")
	require.NoError(t, err)
	defer os.RemoveAll(tempDir)

	// Test metadata JSON
	testMetadata := `{
		"name": "Test Pool",
		"description": "A test stake pool for development",
		"ticker": "TEST",
		"homepage": "https://example.com",
		"extended": {
			"z": "extended metadata"
		}
	}`

	// Create test file
	metadataFile := filepath.Join(tempDir, "metadata.json")
	err = os.WriteFile(metadataFile, []byte(testMetadata), 0o644)
	require.NoError(t, err)

	// Test pool metadata hashing
	err = RunHashMetadata(metadataFile, "pool")
	require.NoError(t, err)

	// Test drep metadata hashing
	err = RunHashMetadata(metadataFile, "drep")
	require.NoError(t, err)
}

func TestRunHashMetadataPreservesFileBytes(t *testing.T) {
	// Create a temporary directory for test files
	tempDir, err := os.MkdirTemp("", "bursa-hash-test")
	require.NoError(t, err)
	defer os.RemoveAll(tempDir)

	// Cardano hashes the bytes of the hosted metadata file. Formatting changes
	// therefore change the digest, even when both files decode to the same JSON.
	metadata1 := `{"name":"Test","value":123}`
	metadata2 := `{
		"name": "Test",
		"value": 123
	}`

	file1 := filepath.Join(tempDir, "metadata1.json")
	file2 := filepath.Join(tempDir, "metadata2.json")

	err = os.WriteFile(file1, []byte(metadata1), 0o644)
	require.NoError(t, err)
	err = os.WriteFile(file2, []byte(metadata2), 0o644)
	require.NoError(t, err)

	// Capture output from both calls
	hash1 := captureStdoutLastLine(t, func() {
		err := RunHashMetadata(file1, "pool")
		require.NoError(t, err)
	})

	hash2 := captureStdoutLastLine(t, func() {
		err := RunHashMetadata(file2, "pool")
		require.NoError(t, err)
	})

	assert.NotEqual(
		t,
		hash1,
		hash2,
		"Metadata hashing must include the file's exact bytes",
	)
}

func TestRunHashMetadataErrors(t *testing.T) {
	// Test with non-existent file
	err := RunHashMetadata("nonexistent.json", "pool")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to read metadata file")

	// Create a temporary directory for test files
	tempDir, err := os.MkdirTemp("", "bursa-hash-test")
	require.NoError(t, err)
	defer os.RemoveAll(tempDir)

	// Test with invalid JSON
	invalidJSONFile := filepath.Join(tempDir, "invalid.json")
	err = os.WriteFile(invalidJSONFile, []byte(`{"invalid": json}`), 0o644)
	require.NoError(t, err)

	err = RunHashMetadata(invalidJSONFile, "pool")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid JSON in metadata file")
}

func TestRunHashMetadataKnownHash(t *testing.T) {
	// Create a temporary directory for test files
	tempDir, err := os.MkdirTemp("", "bursa-hash-test")
	require.NoError(t, err)
	defer os.RemoveAll(tempDir)

	// Test with a known input and expected output
	// This is a simple test case where we know the expected Blake2b-256 hash
	testData := `{"test": "data"}`

	file := filepath.Join(tempDir, "test.json")
	err = os.WriteFile(file, []byte(testData), 0o644)
	require.NoError(t, err)

	// Capture the hash output
	hash := captureStdoutLastLine(t, func() {
		err := RunHashMetadata(file, "pool")
		require.NoError(t, err)
	})

	// Verify the hash matches the expected value
	expectedHash := "8daf56b8e2174d97fbf3928f89b69195194e6b592b01d176bfb3a048211f5e2d"
	assert.Equal(
		t,
		expectedHash,
		hash,
		"Hash should match expected Blake2b-256 value",
	)
}

// canonicalMetadataVector is a pool-metadata document in RFC 8785 form and its
// Blake2b-256 hash. The same pair is pinned in the ui poolops tests; every
// command hashing metadata must produce this hash for these exact bytes.
const (
	canonicalMetadataVector = `{"description":"A pool.","homepage":"https://pool.example","name":"My Pool","ticker":"POOL"}`
	canonicalMetadataHash   = "1687692d9e04a2e58c63ca972c9594cbdea9bae5007455b996dc0a72748abfa5"
)

func TestHashCommandsAgreeOnCanonicalVector(t *testing.T) {
	// Keep log lines off the captured stdout, whatever ran before.
	logging.ConfigureText()
	file := filepath.Join(t.TempDir(), "metadata.json")
	require.NoError(
		t,
		os.WriteFile(file, []byte(canonicalMetadataVector), 0o600),
	)

	hashes := map[string]string{
		"hash metadata": captureStdout(t, func() {
			require.NoError(t, RunHashMetadata(file, "pool"))
		}),
		"hash anchor-data --file-text": captureStdout(t, func() {
			require.NoError(t, RunHashAnchorData("", file, "", "", "", ""))
		}),
		"hash anchor-data --file-binary": captureStdout(t, func() {
			require.NoError(t, RunHashAnchorData("", "", file, "", "", ""))
		}),
		"hash anchor-data --text": captureStdout(t, func() {
			require.NoError(
				t,
				RunHashAnchorData(canonicalMetadataVector, "", "", "", "", ""),
			)
		}),
	}
	for name, got := range hashes {
		assert.Equal(t, canonicalMetadataHash, got, name)
	}
}
