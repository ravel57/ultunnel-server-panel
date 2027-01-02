package job

import (
	"os"
	"slices"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/deviceguard"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

type stubOnlineUsers struct {
	users []xray.OnlineUser
}

func (s *stubOnlineUsers) GetOnlineUsers() ([]xray.OnlineUser, bool, error) {
	return s.users, true, nil
}

func seedDeviceGuardInbound(t *testing.T, protocol model.Protocol, email string) *model.Inbound {
	t.Helper()
	db := database.GetDB()
	inbound := seedLinkedInboundWithClient(t, "in-"+string(protocol)+"-dg", email, 0)
	settings := `{"clients":[{"email":"` + email + `","id":"11111111-1111-1111-1111-111111111111","enable":true,"limitIp":0}]}`
	if err := db.Model(&model.Inbound{}).Where("id = ?", inbound.Id).Updates(map[string]any{
		"protocol": protocol,
		"settings": settings,
	}).Error; err != nil {
		t.Fatalf("update inbound: %v", err)
	}
	if err := db.Model(&model.ClientRecord{}).Where("email = ?", email).Update("enable", true).Error; err != nil {
		t.Fatalf("enable client record: %v", err)
	}
	if err := db.Create(&xray.ClientTraffic{InboundId: inbound.Id, Email: email, Enable: true}).Error; err != nil {
		t.Fatalf("create client traffic: %v", err)
	}
	inbound.Protocol = protocol
	inbound.Settings = settings
	return inbound
}

func TestDeviceGuard_XraySustainedSharingSuspendsAndRestoresWithoutFail2Ban(t *testing.T) {
	setupIntegrationDB(t)
	logDir := t.TempDir()
	t.Setenv("XUI_LOG_FOLDER", logDir)
	t.Setenv("XUI_ENABLE_FAIL2BAN", "false")

	core := &fakeCoreAPI{onOp: func(string) {}}
	startFakeCoreAPI(t, core)

	const email = "ultd-shared01-vless"
	seedDeviceGuardInbound(t, model.VLESS, email)

	now := time.Unix(1_700_000_000, 0)
	stub := &stubOnlineUsers{}
	job := &CheckClientIpJob{
		onlineUsers: stub,
		nowFunc:     func() time.Time { return now },
	}

	// 1. Honest roaming with lingering Wi-Fi socket: 6 ticks (50s), Wi-Fi frozen -> ZERO action.
	wifiFrozen := now.Unix()
	for tick := 0; tick < 6; tick++ {
		stub.users = []xray.OnlineUser{{
			Email: email,
			IPs: []xray.OnlineIP{
				{IP: "95.10.20.5", LastSeen: wifiFrozen},
				{IP: "185.50.60.12", LastSeen: now.Unix()},
			},
		}}
		job.Run()
		now = now.Add(10 * time.Second)
	}
	core.mu.Lock()
	if len(core.ops) != 0 {
		t.Fatalf("honest roaming must trigger zero Xray ops, got %v", core.ops)
	}
	core.mu.Unlock()

	// 2. Sustained concurrent sharing: both distinct /24 subnets actively advance for 50s -> RemoveUser!
	for tick := 0; tick < 6; tick++ {
		stub.users = []xray.OnlineUser{{
			Email: email,
			IPs: []xray.OnlineIP{
				{IP: "95.10.20.5", LastSeen: now.Unix()},
				{IP: "185.50.60.12", LastSeen: now.Unix()},
			},
		}}
		job.Run()
		now = now.Add(10 * time.Second)
	}
	core.mu.Lock()
	if !slices.Equal(core.ops, []string{"remove"}) {
		t.Fatalf("expected single remove after sustained overlap, got %v", core.ops)
	}
	core.mu.Unlock()

	// Fail2ban log must NOT exist — zero IP bans!
	if _, err := os.Stat(xray.GetIPLimitLogPath()); !os.IsNotExist(err) {
		t.Fatalf("device guard must never write fail2ban ban lines, stat err=%v", err)
	}

	// 3. After cooldown elapses (15s), next tick restores user cleanly via AddUser!
	now = now.Add(deviceguard.InitialSuspendCooldown)
	stub.users = nil
	job.Run()

	core.mu.Lock()
	if !slices.Equal(core.ops, []string{"remove", "add"}) {
		t.Fatalf("expected remove followed by add after cooldown, got %v", core.ops)
	}
	core.mu.Unlock()
}

func TestDeviceGuard_XrayLegacyClientAndAllowlistExempt(t *testing.T) {
	setupIntegrationDB(t)
	t.Setenv("XUI_ENABLE_FAIL2BAN", "false")

	core := &fakeCoreAPI{onOp: func(string) {}}
	startFakeCoreAPI(t, core)

	const legacyEmail = "alice-vless"
	seedDeviceGuardInbound(t, model.VLESS, legacyEmail)

	now := time.Unix(1_700_000_000, 0)
	stub := &stubOnlineUsers{}
	job := &CheckClientIpJob{
		onlineUsers: stub,
		nowFunc:     func() time.Time { return now },
	}

	for tick := 0; tick < 8; tick++ {
		stub.users = []xray.OnlineUser{{
			Email: legacyEmail,
			IPs: []xray.OnlineIP{
				{IP: "95.10.20.5", LastSeen: now.Unix()},
				{IP: "185.50.60.12", LastSeen: now.Unix()},
			},
		}}
		job.Run()
		now = now.Add(10 * time.Second)
	}

	core.mu.Lock()
	if len(core.ops) != 0 {
		t.Fatalf("legacy non-ultd client must never be suspended, got %v", core.ops)
	}
	core.mu.Unlock()
}

func TestDeviceGuard_XrayDoesNotRestoreDisabledClientAfterCooldown(t *testing.T) {
	setupIntegrationDB(t)
	t.Setenv("XUI_ENABLE_FAIL2BAN", "false")

	core := &fakeCoreAPI{onOp: func(string) {}}
	startFakeCoreAPI(t, core)

	const email = "ultd-disabled-during-cd-vless"
	seedDeviceGuardInbound(t, model.VLESS, email)

	now := time.Unix(1_700_000_000, 0)
	stub := &stubOnlineUsers{}
	job := &CheckClientIpJob{
		onlineUsers: stub,
		nowFunc:     func() time.Time { return now },
	}

	for tick := 0; tick < 6; tick++ {
		stub.users = []xray.OnlineUser{{
			Email: email,
			IPs: []xray.OnlineIP{
				{IP: "95.10.20.5", LastSeen: now.Unix()},
				{IP: "185.50.60.12", LastSeen: now.Unix()},
			},
		}}
		job.Run()
		now = now.Add(10 * time.Second)
	}

	// Admin disables client while suspended.
	if err := database.GetDB().Model(&model.ClientRecord{}).Where("email = ?", email).Update("enable", false).Error; err != nil {
		t.Fatal(err)
	}

	now = now.Add(deviceguard.InitialSuspendCooldown)
	stub.users = nil
	job.Run()

	core.mu.Lock()
	if !slices.Equal(core.ops, []string{"remove"}) {
		t.Fatalf("disabled client must not be re-added after cooldown, got %v", core.ops)
	}
	core.mu.Unlock()
}
