// Package iperf runs the system iperf3 as a managed server and a one-shot client.
// iperf3 has no official prebuilt binaries, so it comes from the OS package or bin folder.
package iperf

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/mhsanaei/3x-ui/v3/internal/config"
)

// ErrBinaryNotFound means iperf3 is neither in the panel's bin folder nor on PATH.
var ErrBinaryNotFound = errors.New("iperf3 binary not found: install the iperf3 package or place it in the panel bin folder")

// LookupBinary prefers a binary shipped next to Xray over the one on PATH.
func LookupBinary() (string, error) {
	name := "iperf3"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	bundled := filepath.Join(config.GetBinFolderPath(), name)
	if info, err := os.Stat(bundled); err == nil && !info.IsDir() {
		return bundled, nil
	}
	if path, err := exec.LookPath(name); err == nil {
		return path, nil
	}
	return "", ErrBinaryNotFound
}
