package deviceguard

import (
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
)

const (
	// DeviceEmailPrefix marks device-scoped credentials issued by the admin panel.
	DeviceEmailPrefix = "ultd-"

	// EnvDisableSingleClient disables single-client enforcement for ultd-* profiles when set to "true" or "1".
	EnvDisableSingleClient = "XUI_DISABLE_DEVICE_SINGLE_CLIENT"

	// SwitchWindow is the sliding window used to detect rapid multi-network ping-pong.
	SwitchWindow = 60 * time.Second

	// SwitchWarnThreshold is the number of distinct-network switches within SwitchWindow
	// that indicates likely concurrent credential sharing rather than honest roaming.
	SwitchWarnThreshold = 4

	// SwitchWarnInterval rate-limits per-client sharing warnings.
	SwitchWarnInterval = 60 * time.Second
)

// IsDeviceClient reports whether email belongs to a device-scoped license profile (ultd-*).
func IsDeviceClient(email string) bool {
	return strings.HasPrefix(email, DeviceEmailPrefix)
}

// Enabled reports whether automatic single-client protection for ultd-* profiles is enabled.
// It defaults to true unless XUI_DISABLE_DEVICE_SINGLE_CLIENT is set to "true" or "1".
func Enabled() bool {
	v, ok := os.LookupEnv(EnvDisableSingleClient)
	if !ok {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes":
		return false
	default:
		return true
	}
}

// ExtractIP returns the bare IP string from a host, host:port, or bracketed IPv6 string.
func ExtractIP(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.TrimPrefix(raw, "[")
	raw = strings.TrimSuffix(raw, "]")
	return raw
}

// NetworkBucket groups IP addresses that plausibly belong to the same single device
// so mobile CGNAT pools (/24 IPv4) and IPv6 privacy extensions (/64 IPv6) never cause
// false positives for honest users.
func NetworkBucket(raw string) string {
	ipStr := ExtractIP(raw)
	if ipStr == "" {
		return ""
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return ipStr
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return netip.PrefixFrom(addr, 24).Masked().String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

// SwitchTracker tracks recent network-bucket switches for a single device client
// so rapid ping-pong between two concurrent users can be logged without spamming.
type SwitchTracker struct {
	switches []time.Time
	lastWarn time.Time
}

// Record records a switch at now and reports whether a throttled sharing warning
// should be emitted along with the switch count inside SwitchWindow.
func (t *SwitchTracker) Record(now time.Time) (warn bool, count int) {
	cutoff := now.Add(-SwitchWindow)
	kept := t.switches[:0]
	for _, ts := range t.switches {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	t.switches = kept
	count = len(kept)
	if count >= SwitchWarnThreshold && (t.lastWarn.IsZero() || now.Sub(t.lastWarn) >= SwitchWarnInterval) {
		t.lastWarn = now
		return true, count
	}
	return false, count
}

// Stale reports whether the tracker holds no recent switch events as of now.
func (t *SwitchTracker) Stale(now time.Time) bool {
	if len(t.switches) == 0 {
		return true
	}
	return now.Sub(t.switches[len(t.switches)-1]) > SwitchWindow
}
