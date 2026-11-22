package iperf

import (
	"encoding/json"
	"errors"
	"fmt"
)

type run struct {
	mbps        float64
	retransmits int
}

// parseRun reads `iperf3 -J` output. Throughput is the receiving side's figure:
// the sender's count includes data still queued when the test ended.
func parseRun(raw []byte) (run, error) {
	var out struct {
		Error string `json:"error"`
		End   struct {
			SumSent *struct {
				Retransmits int `json:"retransmits"`
			} `json:"sum_sent"`
			SumReceived *struct {
				BitsPerSecond float64 `json:"bits_per_second"`
			} `json:"sum_received"`
		} `json:"end"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return run{}, fmt.Errorf("decode iperf3 output: %w", err)
	}
	if out.Error != "" {
		return run{}, errors.New(out.Error)
	}
	if out.End.SumReceived == nil {
		return run{}, errors.New("iperf3 finished with no throughput summary")
	}
	r := run{mbps: out.End.SumReceived.BitsPerSecond / 1e6}
	if out.End.SumSent != nil {
		r.retransmits = out.End.SumSent.Retransmits
	}
	return r, nil
}
