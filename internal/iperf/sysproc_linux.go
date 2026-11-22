//go:build linux

package iperf

import (
	"os/exec"
	"syscall"
)

// Pdeathsig keeps a SIGKILLed panel from leaving an iperf3 holding the port.
func bindToParent(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
