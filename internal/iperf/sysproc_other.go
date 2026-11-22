//go:build !linux

package iperf

import "os/exec"

func bindToParent(_ *exec.Cmd) {}
