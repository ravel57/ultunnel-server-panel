package deviceguard

import "time"

const (
	// OverlapFreshnessWindow defines how recent a bucket's latest Xray OnlineMap
	// dispatch timestamp must be for that bucket to count as actively generating traffic.
	OverlapFreshnessWindow = 45 * time.Second

	// OverlapMinDuration is the continuous multi-network overlap duration required
	// before the first non-banning credential suspension triggers.
	OverlapMinDuration = 50 * time.Second

	// OverlapRepeatDuration is the shorter confirmation window used when the same
	// ultd-* client resumes multi-network sharing shortly after a prior suspension.
	OverlapRepeatDuration = 30 * time.Second

	// OverlapRepeatWindow is how long a prior enforcement elevates sensitivity.
	OverlapRepeatWindow = 5 * time.Minute

	// InitialSuspendCooldown is the first temporary Xray credential suspension duration.
	InitialSuspendCooldown = 15 * time.Second

	// RepeatSuspendCooldown is the suspension duration for repeat sharing within OverlapRepeatWindow.
	RepeatSuspendCooldown = 30 * time.Second

	// overlapStateTTL bounds how long idle per-email state is retained in memory.
	overlapStateTTL = 10 * time.Minute
)

// OverlapDecision describes the outcome of evaluating one scan tick for a ultd-* client.
type OverlapDecision struct {
	Enforce         bool
	Cooldown        time.Duration
	ActiveBuckets   int
	OverlapDuration time.Duration
}

type overlapState struct {
	firstOverlapAt time.Time
	lastSeenTick   time.Time
	lastEnforcedAt time.Time
	baseline       map[string]int64
}

// OverlapTracker detects sustained concurrent multi-network usage of a single ultd-*
// Xray profile while remaining immune to Wi-Fi<->4G roaming, lingering half-open
// sockets, mobile CGNAT pools (/24), and IPv6 privacy address rotation (/64).
type OverlapTracker struct {
	states map[string]*overlapState
}

// NewOverlapTracker creates an empty OverlapTracker.
func NewOverlapTracker() *OverlapTracker {
	return &OverlapTracker{states: make(map[string]*overlapState)}
}

// Observe evaluates a single scan's live IP observations (ip -> lastSeen unix seconds)
// for one ultd-* email at time now.
func (t *OverlapTracker) Observe(email string, ipLastSeen map[string]int64, now time.Time) OverlapDecision {
	if !IsDeviceClient(email) || len(ipLastSeen) < 2 {
		t.resetStreak(email, now)
		return OverlapDecision{}
	}

	nowUnix := now.Unix()
	freshCutoff := nowUnix - int64(OverlapFreshnessWindow/time.Second)

	bucketMax := make(map[string]int64, len(ipLastSeen))
	for ip, ts := range ipLastSeen {
		if ts <= 0 {
			ts = nowUnix
		}
		if ts < freshCutoff {
			continue
		}
		bucket := NetworkBucket(ip)
		if bucket == "" {
			continue
		}
		if prev, ok := bucketMax[bucket]; !ok || ts > prev {
			bucketMax[bucket] = ts
		}
	}

	if len(bucketMax) < 2 {
		t.resetStreak(email, now)
		return OverlapDecision{}
	}

	if t.states == nil {
		t.states = make(map[string]*overlapState)
	}
	st := t.states[email]
	if st == nil {
		st = &overlapState{}
		t.states[email] = st
	}
	st.lastSeenTick = now

	// First tick of a new overlap streak: snapshot each active bucket's baseline
	// timestamp so we can confirm genuine mutual activity rather than a lingering
	// dead socket from an honest Wi-Fi -> 4G handoff.
	if st.firstOverlapAt.IsZero() {
		st.firstOverlapAt = now
		st.baseline = make(map[string]int64, len(bucketMax))
		for b, ts := range bucketMax {
			st.baseline[b] = ts
		}
		return OverlapDecision{}
	}

	// Count buckets that either appeared newly during the streak or advanced their
	// lastSeen timestamp past the baseline snapshot.
	progressed := 0
	for b, ts := range bucketMax {
		baseTs, existed := st.baseline[b]
		if !existed {
			st.baseline[b] = ts
			progressed++
		} else if ts > baseTs {
			progressed++
		}
	}

	isRepeat := !st.lastEnforcedAt.IsZero() && now.Sub(st.lastEnforcedAt) <= OverlapRepeatWindow
	minDuration := OverlapMinDuration
	cooldown := InitialSuspendCooldown
	if isRepeat {
		minDuration = OverlapRepeatDuration
		cooldown = RepeatSuspendCooldown
	}

	elapsed := now.Sub(st.firstOverlapAt)
	if progressed >= 2 && elapsed >= minDuration {
		st.firstOverlapAt = time.Time{}
		st.baseline = nil
		st.lastEnforcedAt = now
		return OverlapDecision{
			Enforce:         true,
			Cooldown:        cooldown,
			ActiveBuckets:   len(bucketMax),
			OverlapDuration: elapsed,
		}
	}

	return OverlapDecision{}
}

// Prune resets streaks for emails absent from observedEmails and removes idle entries.
func (t *OverlapTracker) Prune(observedEmails map[string]struct{}, now time.Time) {
	if len(t.states) == 0 {
		return
	}
	for email, st := range t.states {
		if _, present := observedEmails[email]; !present {
			st.firstOverlapAt = time.Time{}
			st.baseline = nil
		}
		if st.firstOverlapAt.IsZero() &&
			now.Sub(st.lastSeenTick) > overlapStateTTL &&
			(st.lastEnforcedAt.IsZero() || now.Sub(st.lastEnforcedAt) > OverlapRepeatWindow) {
			delete(t.states, email)
		}
	}
}

func (t *OverlapTracker) resetStreak(email string, now time.Time) {
	if st := t.states[email]; st != nil {
		st.firstOverlapAt = time.Time{}
		st.baseline = nil
		st.lastSeenTick = now
	}
}
