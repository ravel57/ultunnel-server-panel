package job

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/deviceguard"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

type pendingDeviceSuspension struct {
	inbound  *model.Inbound
	email    string
	decision deviceguard.OverlapDecision
}

type suspendedDevice struct {
	inbound      *model.Inbound
	email        string
	protocol     string
	clientConfig map[string]any
	restoreAt    time.Time
	timer        *time.Timer
}

func (j *CheckClientIpJob) now() time.Time {
	if j.nowFunc != nil {
		return j.nowFunc()
	}
	return time.Now()
}

func hasObservedDeviceClient(observed map[string]map[string]int64) bool {
	for email := range observed {
		if deviceguard.IsDeviceClient(email) {
			return true
		}
	}
	return false
}

func isXrayDeviceGuardProtocol(protocol model.Protocol) bool {
	switch string(protocol) {
	case "vmess", "vless", "trojan", "shadowsocks", "hysteria", "masque":
		return true
	default:
		return false
	}
}

func (j *CheckClientIpJob) observeDeviceClient(email string, ipTimestamps map[string]int64, now time.Time) deviceguard.OverlapDecision {
	if j.deviceOverlap == nil {
		j.deviceOverlap = deviceguard.NewOverlapTracker()
	}
	if j.allowlist.empty() {
		return j.deviceOverlap.Observe(email, ipTimestamps, now)
	}
	filtered := make(map[string]int64, len(ipTimestamps))
	for ip, ts := range ipTimestamps {
		if j.allowlist.contains(ip) {
			continue
		}
		filtered[ip] = ts
	}
	return j.deviceOverlap.Observe(email, filtered, now)
}

func suspendedDeviceKey(inboundTag, email string) string {
	return inboundTag + "|" + email
}

// suspendDeviceClientTemporarily removes an actively shared ultd-* credential from
// Xray's in-memory validator for a short cooldown without banning any IP address or
// mutating the database, then restores it automatically when the cooldown expires.
func (j *CheckClientIpJob) suspendDeviceClientTemporarily(inbound *model.Inbound, clientEmail string, clients []model.Client, decision deviceguard.OverlapDecision) {
	if !isXrayDeviceGuardProtocol(inbound.Protocol) {
		return
	}

	key := suspendedDeviceKey(inbound.Tag, clientEmail)
	j.deviceMu.Lock()
	if j.suspended != nil {
		if _, already := j.suspended[key]; already {
			j.deviceMu.Unlock()
			return
		}
	}
	j.deviceMu.Unlock()

	var clientConfig map[string]any
	var reverseClient bool
	for _, client := range clients {
		if client.Email == clientEmail {
			clientBytes, _ := json.Marshal(client)
			_ = json.Unmarshal(clientBytes, &clientConfig)
			reverseClient = client.Reverse != nil
			break
		}
	}
	if clientConfig == nil || reverseClient {
		return
	}

	protocol := string(inbound.Protocol)
	if protocol == "shadowsocks" {
		var inboundSettings map[string]any
		if err := json.Unmarshal([]byte(inbound.Settings), &inboundSettings); err == nil {
			if method, ok := inboundSettings["method"].(string); ok && method != "" {
				clientConfig["cipher"] = method
			}
		}
	}

	var xrayAPI xray.XrayAPI
	if err := xrayAPI.Init(j.resolveXrayAPIPort()); err != nil {
		logger.Warningf("[DeviceGuard] Failed to init Xray API for %s: %v", clientEmail, err)
		return
	}
	defer xrayAPI.Close()

	if err := xrayAPI.RemoveUser(inbound.Tag, clientEmail); err != nil {
		logger.Warningf("[DeviceGuard] Failed to suspend %s on %s: %v", clientEmail, inbound.Tag, err)
		return
	}

	cooldown := decision.Cooldown
	if cooldown <= 0 {
		cooldown = deviceguard.InitialSuspendCooldown
	}
	restoreAt := j.now().Add(cooldown)
	entry := &suspendedDevice{
		inbound:      inbound,
		email:        clientEmail,
		protocol:     protocol,
		clientConfig: clientConfig,
		restoreAt:    restoreAt,
	}

	j.deviceMu.Lock()
	if j.suspended == nil {
		j.suspended = make(map[string]*suspendedDevice)
	}
	j.suspended[key] = entry
	if j.nowFunc == nil {
		entry.timer = time.AfterFunc(cooldown, func() {
			j.restoreSuspendedClient(key)
		})
	}
	j.deviceMu.Unlock()

	logger.Warningf("[DeviceGuard] sustained concurrent sharing for %s on %s (%d active networks over %s); credential suspended for %s (no IP ban)",
		clientEmail, inbound.Tag, decision.ActiveBuckets, decision.OverlapDuration.Round(time.Second), cooldown)
}

func (j *CheckClientIpJob) restoreDueSuspendedClients() {
	now := j.now()
	var dueKeys []string

	j.deviceMu.Lock()
	for key, entry := range j.suspended {
		if !now.Before(entry.restoreAt) {
			dueKeys = append(dueKeys, key)
		}
	}
	j.deviceMu.Unlock()

	for _, key := range dueKeys {
		j.restoreSuspendedClient(key)
	}
}

func (j *CheckClientIpJob) restoreSuspendedClient(key string) {
	j.deviceMu.Lock()
	entry, ok := j.suspended[key]
	if !ok {
		j.deviceMu.Unlock()
		return
	}
	delete(j.suspended, key)
	if entry.timer != nil {
		entry.timer.Stop()
	}
	j.deviceMu.Unlock()

	if !j.clientStillServed(entry.inbound.Id, entry.email) {
		logger.Infof("[DeviceGuard] Not restoring %s: disabled or removed during cooldown", entry.email)
		return
	}

	var xrayAPI xray.XrayAPI
	if err := xrayAPI.Init(j.resolveXrayAPIPort()); err != nil {
		logger.Warningf("[DeviceGuard] Failed to init Xray API to restore %s: %v", entry.email, err)
		j.requeueRestore(key, entry)
		return
	}
	defer xrayAPI.Close()

	if err := xrayAPI.AddUser(entry.protocol, entry.inbound.Tag, entry.clientConfig); err != nil {
		logger.Warningf("[DeviceGuard] Failed to restore %s on %s: %v", entry.email, entry.inbound.Tag, err)
		j.requeueRestore(key, entry)
		return
	}

	if !j.clientStillServed(entry.inbound.Id, entry.email) {
		logger.Infof("[DeviceGuard] Removing %s again: disabled or removed during restore", entry.email)
		if err := xrayAPI.RemoveUser(entry.inbound.Tag, entry.email); err != nil {
			logger.Warningf("[DeviceGuard] Failed to re-remove %s: %v", entry.email, err)
		}
		return
	}

	logger.Infof("[DeviceGuard] Restored %s on %s after cooldown", entry.email, entry.inbound.Tag)
}

func (j *CheckClientIpJob) requeueRestore(key string, entry *suspendedDevice) {
	j.deviceMu.Lock()
	defer j.deviceMu.Unlock()
	if j.suspended == nil {
		j.suspended = make(map[string]*suspendedDevice)
	}
	if _, exists := j.suspended[key]; exists {
		return
	}
	// Retry on the next 10s scan tick so a transient Xray API hiccup never leaves a client stuck removed.
	entry.restoreAt = j.now()
	entry.timer = nil
	j.suspended[key] = entry
	logger.Debug(fmt.Sprintf("[DeviceGuard] Re-queued restore for %s", entry.email))
}
