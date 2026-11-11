package tlsproxy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestSettingsRejectAmbiguousCredentials(t *testing.T) {
	for _, protocol := range []model.Protocol{"anytls", "shadowtls", "trusttunnel"} {
		t.Run(string(protocol), func(t *testing.T) {
			ib := &model.Inbound{Protocol: protocol, Port: 443, Settings: `{"certificate":"cert.pem","private_key":"key.pem","server_name":"vpn.example","handshake_server":"example.org:443","shadowsocks_password":"inner-secret","clients":[{"email":"alice","password":"secret","enable":true},{"email":"bob","password":"secret","enable":true}]}`}
			_, err := Parse(ib)
			if protocol == "trusttunnel" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "duplicate password") {
				t.Fatalf("wanted duplicate password rejection, got %v", err)
			}
		})
	}
}

func TestSettingsFilterDisabledUsersWithoutChangingStorage(t *testing.T) {
	ib := &model.Inbound{Protocol: "anytls", Port: 443, Settings: `{"certificate":"cert.pem","private_key":"key.pem","clients":[{"email":"alice","password":"a","enable":true},{"email":"bob","password":"b","enable":false}]}`}
	original := ib.Settings
	inst, err := Parse(ib)
	if err != nil {
		t.Fatal(err)
	}
	if len(inst.Clients) != 1 || inst.Clients[0].Email != "alice" {
		t.Fatalf("active clients = %+v", inst.Clients)
	}
	if ib.Settings != original {
		t.Fatal("parsing rewrote stored clients")
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(ib.Settings), &raw); err != nil {
		t.Fatal(err)
	}
}
