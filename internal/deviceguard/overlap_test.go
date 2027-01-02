package deviceguard

import (
	"testing"
	"time"
)

func TestOverlapTracker_HonestCGNATAndIPv6PrivacyNeverTrigger(t *testing.T) {
	tr := NewOverlapTracker()
	base := time.Unix(1_700_000_000, 0)

	for tick := 0; tick < 12; tick++ {
		now := base.Add(time.Duration(tick) * 10 * time.Second)
		ts := now.Unix()
		// Two IPs in the same /24 CGNAT pool continuously active.
		d1 := tr.Observe("ultd-abc123-vless", map[string]int64{
			"185.10.20.11": ts,
			"185.10.20.88": ts,
		}, now)
		if d1.Enforce {
			t.Fatalf("same /24 CGNAT must never trigger (tick %d)", tick)
		}
		// Two IPv6 privacy addresses in the same /64.
		d2 := tr.Observe("ultd-abc123-trojan", map[string]int64{
			"2001:db8:1:2::10":   ts,
			"2001:db8:1:2::abcd": ts,
		}, now)
		if d2.Enforce {
			t.Fatalf("same /64 IPv6 must never trigger (tick %d)", tick)
		}
	}
}

func TestOverlapTracker_HonestWiFiTo4GRoamingWithLingeringSocketNeverTriggers(t *testing.T) {
	tr := NewOverlapTracker()
	base := time.Unix(1_700_000_000, 0)
	wifiLastSeen := base.Unix()

	// Honest user switches from Wi-Fi (95.10.20.5) to 4G (185.50.60.12).
	// Old Wi-Fi socket lingers in Xray OnlineMap with frozen lastSeen.
	for tick := 0; tick < 12; tick++ {
		now := base.Add(time.Duration(tick) * 10 * time.Second)
		d := tr.Observe("ultd-roam-vless", map[string]int64{
			"95.10.20.5":   wifiLastSeen, // frozen!
			"185.50.60.12": now.Unix(),   // actively advancing
		}, now)
		if d.Enforce {
			t.Fatalf("honest Wi-Fi->4G roaming with lingering socket must never trigger (tick %d)", tick)
		}
	}
}

func TestOverlapTracker_BriefDoorwayBounceNeverTriggers(t *testing.T) {
	tr := NewOverlapTracker()
	base := time.Unix(1_700_000_000, 0)

	// 30 seconds of overlap during Wi-Fi/4G handoff, then settles on 4G only.
	for tick := 0; tick < 4; tick++ {
		now := base.Add(time.Duration(tick) * 10 * time.Second)
		d := tr.Observe("ultd-bounce-vless", map[string]int64{
			"95.10.20.5":   now.Unix(),
			"185.50.60.12": now.Unix(),
		}, now)
		if d.Enforce {
			t.Fatalf("transient 30s overlap must not trigger (tick %d)", tick)
		}
	}
	// Settles on single network -> streak resets.
	for tick := 4; tick < 10; tick++ {
		now := base.Add(time.Duration(tick) * 10 * time.Second)
		d := tr.Observe("ultd-bounce-vless", map[string]int64{
			"185.50.60.12": now.Unix(),
		}, now)
		if d.Enforce {
			t.Fatalf("single active network must not trigger (tick %d)", tick)
		}
	}
}

func TestOverlapTracker_LegacyNonDeviceClientNeverTriggers(t *testing.T) {
	tr := NewOverlapTracker()
	base := time.Unix(1_700_000_000, 0)

	for tick := 0; tick < 10; tick++ {
		now := base.Add(time.Duration(tick) * 10 * time.Second)
		d := tr.Observe("alice-vless", map[string]int64{
			"95.10.20.5":   now.Unix(),
			"185.50.60.12": now.Unix(),
		}, now)
		if d.Enforce {
			t.Fatalf("legacy non-ultd client must never trigger (tick %d)", tick)
		}
	}
}

func TestOverlapTracker_SustainedMultiNetworkAbuseTriggersAndEscalates(t *testing.T) {
	tr := NewOverlapTracker()
	base := time.Unix(1_700_000_000, 0)

	// First offense: 50s continuous mutual activity across 2 distinct /24 subnets.
	triggeredAt := -1
	for tick := 0; tick < 8; tick++ {
		now := base.Add(time.Duration(tick) * 10 * time.Second)
		d := tr.Observe("ultd-abuser-vless", map[string]int64{
			"95.10.20.5":   now.Unix(),
			"185.50.60.12": now.Unix(),
		}, now)
		if d.Enforce {
			triggeredAt = tick
			if d.Cooldown != InitialSuspendCooldown {
				t.Fatalf("first cooldown = %s, want %s", d.Cooldown, InitialSuspendCooldown)
			}
			if d.ActiveBuckets != 2 {
				t.Fatalf("active buckets = %d, want 2", d.ActiveBuckets)
			}
			break
		}
	}
	if triggeredAt != 5 {
		t.Fatalf("expected first trigger at tick 5 (50s), got tick %d", triggeredAt)
	}

	// Repeat offense within RepeatWindow: triggers faster (30s) with RepeatSuspendCooldown.
	repeatBase := base.Add(80 * time.Second)
	repeatAt := -1
	for tick := 0; tick < 6; tick++ {
		now := repeatBase.Add(time.Duration(tick) * 10 * time.Second)
		d := tr.Observe("ultd-abuser-vless", map[string]int64{
			"95.10.20.5":   now.Unix(),
			"185.50.60.12": now.Unix(),
		}, now)
		if d.Enforce {
			repeatAt = tick
			if d.Cooldown != RepeatSuspendCooldown {
				t.Fatalf("repeat cooldown = %s, want %s", d.Cooldown, RepeatSuspendCooldown)
			}
			break
		}
	}
	if repeatAt != 3 {
		t.Fatalf("expected repeat trigger at tick 3 (30s), got tick %d", repeatAt)
	}
}
