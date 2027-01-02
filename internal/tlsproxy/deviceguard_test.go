package tlsproxy

import (
	"sync/atomic"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/deviceguard"
)

func TestAcquireSession_DeviceClientSameNetworkAllowsUnlimitedStreams(t *testing.T) {
	s := NewServer(Instance{
		Protocol: "anytls",
		Settings: Settings{
			Clients: []Client{{Email: "ultd-a1b2c3-anytls", Password: "p", LimitIP: 0}},
		},
	}, nil)

	var evicted atomic.Int32
	rel1, err := s.acquireSession("ultd-a1b2c3-anytls", "185.10.20.11", func() { evicted.Add(1) })
	if err != nil {
		t.Fatalf("stream 1 failed: %v", err)
	}
	defer rel1()

	// Same mobile CGNAT /24 subnet must not evict existing streams.
	rel2, err := s.acquireSession("ultd-a1b2c3-anytls", "185.10.20.240", func() { evicted.Add(1) })
	if err != nil {
		t.Fatalf("stream 2 failed: %v", err)
	}
	defer rel2()

	if evicted.Load() != 0 {
		t.Fatalf("expected 0 evictions within same /24, got %d", evicted.Load())
	}
}

func TestAcquireSession_DeviceClientNewNetworkEvictsOldWithoutRejectingNew(t *testing.T) {
	s := NewServer(Instance{
		Protocol: "trusttunnel",
		Settings: Settings{
			Clients: []Client{{Email: "ultd-roam01-trusttunnel", Password: "p", LimitIP: 0}},
		},
	}, nil)

	var wifiEvicted atomic.Int32
	relWifi1, err := s.acquireSession("ultd-roam01-trusttunnel", "95.10.20.5", func() { wifiEvicted.Add(1) })
	if err != nil {
		t.Fatalf("wifi stream 1: %v", err)
	}
	defer relWifi1()
	relWifi2, err := s.acquireSession("ultd-roam01-trusttunnel", "95.10.20.9", func() { wifiEvicted.Add(1) })
	if err != nil {
		t.Fatalf("wifi stream 2: %v", err)
	}
	defer relWifi2()

	// Client roams to 4G (different /24): new connection succeeds immediately, old Wi-Fi streams are evicted.
	var cellEvicted atomic.Int32
	relCell, err := s.acquireSession("ultd-roam01-trusttunnel", "185.50.60.12", func() { cellEvicted.Add(1) })
	if err != nil {
		t.Fatalf("4G stream should be accepted seamlessly, got error: %v", err)
	}
	defer relCell()

	if wifiEvicted.Load() != 2 {
		t.Fatalf("expected both old Wi-Fi streams to be evicted, got %d", wifiEvicted.Load())
	}
	if cellEvicted.Load() != 0 {
		t.Fatalf("new 4G stream must not be evicted, got %d", cellEvicted.Load())
	}

	// Second user reconnecting from original network evicts the 4G stream (ping-pong).
	relBack, err := s.acquireSession("ultd-roam01-trusttunnel", "95.10.20.5", func() {})
	if err != nil {
		t.Fatalf("reconnect stream: %v", err)
	}
	defer relBack()

	if cellEvicted.Load() != 1 {
		t.Fatalf("expected 4G stream to be evicted on ping-pong, got %d", cellEvicted.Load())
	}
}

func TestAcquireSession_LegacyClientAndEnvDisableUntouched(t *testing.T) {
	s := NewServer(Instance{
		Protocol: "naive",
		Settings: Settings{
			Clients: []Client{
				{Email: "alice-naive", Password: "p", LimitIP: 0},
				{Email: "ultd-disabled-naive", Password: "p", LimitIP: 0},
			},
		},
	}, nil)

	var legacyEvicted atomic.Int32
	r1, err := s.acquireSession("alice-naive", "95.10.20.5", func() { legacyEvicted.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	defer r1()
	r2, err := s.acquireSession("alice-naive", "185.50.60.12", func() { legacyEvicted.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	defer r2()
	if legacyEvicted.Load() != 0 {
		t.Fatalf("legacy non-ultd client must never be evicted, got %d", legacyEvicted.Load())
	}

	t.Setenv(deviceguard.EnvDisableSingleClient, "true")
	var disabledEvicted atomic.Int32
	d1, err := s.acquireSession("ultd-disabled-naive", "95.10.20.5", func() { disabledEvicted.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	defer d1()
	d2, err := s.acquireSession("ultd-disabled-naive", "185.50.60.12", func() { disabledEvicted.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	defer d2()
	if disabledEvicted.Load() != 0 {
		t.Fatalf("env kill-switch should disable eviction, got %d", disabledEvicted.Load())
	}
}
