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
	"fmt"
	"os"
)

// stdoutWriter writes to the current os.Stdout and remembers the first write
// error, so a command printing several lines can report a failure once.
type stdoutWriter struct {
	err error
}

func (w *stdoutWriter) Write(p []byte) (int, error) {
	n, err := os.Stdout.Write(p)
	if err != nil && w.err == nil {
		w.err = err
	}
	return n, err
}

func (w *stdoutWriter) printf(format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}

func (w *stdoutWriter) println(a ...any) {
	_, _ = fmt.Fprintln(w, a...)
}

// result returns the first write error, wrapped, or nil.
func (w *stdoutWriter) result() error {
	if w.err != nil {
		return fmt.Errorf("failed to write to standard output: %w", w.err)
	}
	return nil
}

// printlnStdout prints to standard output and returns the write error.
func printlnStdout(a ...any) error {
	var w stdoutWriter
	w.println(a...)
	return w.result()
}

// printfStdout prints to standard output and returns the write error.
func printfStdout(format string, a ...any) error {
	var w stdoutWriter
	w.printf(format, a...)
	return w.result()
}

// printStdout prints to standard output and returns the write error.
func printStdout(a ...any) error {
	var w stdoutWriter
	_, _ = fmt.Fprint(&w, a...)
	return w.result()
}

// writeOutputFile writes data to path with mode 0600. The mode passed to
// OpenFile applies only when the file is created, so it is set explicitly to
// cover a file that already exists with broader permissions.
func writeOutputFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
