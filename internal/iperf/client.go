package iperf

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"time"
)

// Target is the iperf3 server a measurement is run against.
type Target struct {
	Host string
	Port int
}

// Measurement holds both directions from the measuring side's point of view:
// upload is client to server, download is server to client.
type Measurement struct {
	UploadMbps        float64 `json:"uploadMbps" example:"412.7"`
	DownloadMbps      float64 `json:"downloadMbps" example:"655.3"`
	UploadRetransmits int     `json:"uploadRetransmits" example:"3"`
}

const (
	connectTimeout = 5 * time.Second
	// Covers iperf3's own start-up and teardown around the timed part of a run.
	runOverhead = 5 * time.Second
)

// Measure runs one upload and one download test of the given length each.
func Measure(ctx context.Context, target Target, seconds int) (Measurement, error) {
	bin, err := LookupBinary()
	if err != nil {
		return Measurement{}, err
	}
	up, err := runClient(ctx, bin, target, seconds, false)
	if err != nil {
		return Measurement{}, err
	}
	down, err := runClient(ctx, bin, target, seconds, true)
	if err != nil {
		return Measurement{}, err
	}
	return Measurement{UploadMbps: up.mbps, DownloadMbps: down.mbps, UploadRetransmits: up.retransmits}, nil
}

func runClient(ctx context.Context, bin string, target Target, seconds int, reverse bool) (run, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(seconds)*time.Second+connectTimeout+runOverhead)
	defer cancel()

	args := []string{
		"-c", target.Host,
		"-p", strconv.Itoa(target.Port),
		"-t", strconv.Itoa(seconds),
		"--connect-timeout", strconv.Itoa(int(connectTimeout / time.Millisecond)),
		"-J",
	}
	if reverse {
		args = append(args, "-R")
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = time.Second
	out, runErr := cmd.Output()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return run{}, fmt.Errorf("iperf3 test to %s aborted: %w", net.JoinHostPort(target.Host, strconv.Itoa(target.Port)), ctxErr)
	}
	r, parseErr := parseRun(out)
	if parseErr == nil {
		return r, nil
	}
	var exitErr *exec.ExitError
	if runErr != nil && !errors.As(runErr, &exitErr) {
		return run{}, runErr
	}
	return run{}, parseErr
}
