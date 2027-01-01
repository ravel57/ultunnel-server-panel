package service

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/dbtest"
	"github.com/mhsanaei/3x-ui/v3/internal/tlsproxy"
)

func TestProvisionOLCRTCUsesRoomAndReusesInbound(t *testing.T) {
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "x-ui.db"))
	svc := &InboundService{}
	request := ProvisionInboundRequest{Protocol: "olcrtc", OLCRTCSettings: tlsproxy.OLCRTCSettings{Room: "https://meet.example.org/ultunnel-test"}}
	first, _, err := svc.ProvisionInbound(1, request)
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	if err := json.Unmarshal([]byte(first.Settings), &settings); err != nil {
		t.Fatal(err)
	}
	if settings["room"] != request.Room || settings["provider"] != "jitsi" ||
		settings["transport"] != "datachannel" || first.Listen != "127.0.0.1" {
		t.Fatalf("unexpected provisioned inbound: %#v, listen %q", settings, first.Listen)
	}
	again, _, err := svc.ProvisionInbound(1, request)
	if err != nil || again.Id != first.Id {
		t.Fatalf("retry returned %#v, %v; want inbound %d", again, err, first.Id)
	}
	request.Room = "https://meet.example.org/another-room"
	if _, _, err := svc.ProvisionInbound(1, request); err == nil || !strings.Contains(err.Error(), "different olcRTC settings") {
		t.Fatalf("changing a room on retry returned %v", err)
	}
}
