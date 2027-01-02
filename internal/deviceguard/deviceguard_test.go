package deviceguard

import (
	"testing"
	"time"
)

func TestIsDeviceClient(t *testing.T) {
	cases := []struct {
		email string
		want  bool
	}{
		{"ultd-a1b2c3d4e5f6-vless", true},
		{"ultd-001122334455-tuic", true},
		{"alice-vless", false},
		{"user-ultd-123", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsDeviceClient(tc.email); got != tc.want {
			t.Fatalf("IsDeviceClient(%q) = %v, want %v", tc.email, got, tc.want)
		}
	}
}

func TestEnabledEnvToggle(t *testing.T) {
	t.Setenv(EnvDisableSingleClient, "")
	if !Enabled() {
		t.Fatal("expected enabled by default")
	}
	t.Setenv(EnvDisableSingleClient, "false")
	if !Enabled() {
		t.Fatal("expected enabled when false")
	}
	t.Setenv(EnvDisableSingleClient, "true")
	if Enabled() {
		t.Fatal("expected disabled when true")
	}
	t.Setenv(EnvDisableSingleClient, "1")
	if Enabled() {
		t.Fatal("expected disabled when 1")
	}
}

func TestNetworkBucket(t *testing.T) {
	// Same mobile CGNAT /24 maps to the same bucket.
	if b1, b2 := NetworkBucket("185.10.20.11:51234"), NetworkBucket("185.10.20.240"); b1 != "185.10.20.0/24" || b1 != b2 {
		t.Fatalf("same /24 IPv4 should match: %q vs %q", b1, b2)
	}
	// IPv4-mapped IPv6 unmaps cleanly to IPv4 /24.
	if got := NetworkBucket("[::ffff:185.10.20.55]:443"); got != "185.10.20.0/24" {
		t.Fatalf("mapped IPv4 = %q, want 185.10.20.0/24", got)
	}
	// Different /24 subnets produce different buckets.
	if b1, b2 := NetworkBucket("185.10.20.11"), NetworkBucket("185.10.21.11"); b1 == b2 {
		t.Fatalf("different /24 subnets must differ: %q", b1)
	}
	// Same IPv6 /64 (privacy extension rotation) maps to the same bucket.
	if b1, b2 := NetworkBucket("[2001:db8:abcd:1234::1]:443"), NetworkBucket("2001:db8:abcd:1234:ffff::99"); b1 != "2001:db8:abcd:1234::/64" || b1 != b2 {
		t.Fatalf("same /64 IPv6 should match: %q vs %q", b1, b2)
	}
	// Different IPv6 /64 subnets differ.
	if b1, b2 := NetworkBucket("2001:db8:abcd:1234::1"), NetworkBucket("2001:db8:abcd:5678::1"); b1 == b2 {
		t.Fatalf("different /64 IPv6 must differ: %q", b1)
	}
	if got := NetworkBucket(""); got != "" {
		t.Fatalf("empty input = %q, want empty", got)
	}
}

func TestSwitchTrackerThresholdAndThrottle(t *testing.T) {
	var tr SwitchTracker
	base := time.Unix(1_700_000_000, 0)

	// 1..3 switches (honest roaming / doorway bounce) should never warn.
	for i := 0; i < SwitchWarnThreshold-1; i++ {
		if warn, count := tr.Record(base.Add(time.Duration(i) * 5 * time.Second)); warn || count != i+1 {
			t.Fatalf("switch %d: warn=%v count=%d", i+1, warn, count)
		}
	}
	// 4th switch within 60s triggers warning.
	if warn, count := tr.Record(base.Add(15 * time.Second)); !warn || count != SwitchWarnThreshold {
		t.Fatalf("expected warning at threshold: warn=%v count=%d", warn, count)
	}
	// 5th switch immediately after is throttled.
	if warn, _ := tr.Record(base.Add(20 * time.Second)); warn {
		t.Fatal("expected warning to be throttled within SwitchWarnInterval")
	}
	// After window expires, old switches are pruned.
	if !tr.Stale(base.Add(20*time.Second + SwitchWindow + time.Second)) {
		t.Fatal("expected tracker to be stale after SwitchWindow")
	}
}
