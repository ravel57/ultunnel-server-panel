package iperf

import (
	"math"
	"os"
	"strings"
	"testing"
)

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestParseRun(t *testing.T) {
	tests := []struct {
		name        string
		fixture     string
		wantMbps    float64
		wantRetrans int
	}{
		// Throughput is what the receiving side saw, not what the sender pushed.
		{"upload linux with retransmits", "up_linux.json", 932.4, 12},
		{"upload macos has no retransmit counter", "up.json", 67783.463889, 0},
		{"reverse run measures the client receiving", "down.json", 73729.450890, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseRun(readFixture(t, tt.fixture))
			if err != nil {
				t.Fatal(err)
			}
			if math.Abs(got.mbps-tt.wantMbps) > 0.001 {
				t.Errorf("mbps = %v, want %v", got.mbps, tt.wantMbps)
			}
			if got.retransmits != tt.wantRetrans {
				t.Errorf("retransmits = %d, want %d", got.retransmits, tt.wantRetrans)
			}
		})
	}
}

func TestParseRunErrors(t *testing.T) {
	tests := []struct {
		name    string
		raw     []byte
		wantErr string
	}{
		{"iperf3 reports its own error", readFixture(t, "refused.json"), "unable to connect to server: Connection refused"},
		{"not json", []byte("iperf3: command not found"), "decode"},
		{"empty output", nil, "decode"},
		{"finished without a received summary", []byte(`{"end":{}}`), "no throughput"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseRun(tt.raw)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}
