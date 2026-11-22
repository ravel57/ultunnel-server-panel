package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func probeIperfPort(t *testing.T, statusObj string) int {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"obj":` + statusObj + `}`))
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())
	n := &model.Node{Scheme: "http", Address: u.Hostname(), Port: port, BasePath: "/", ApiToken: "t", AllowPrivateAddress: true}
	patch, err := (&NodeService{}).probe(context.Background(), n, "")
	if err != nil {
		t.Fatal(err)
	}
	return patch.IperfPort
}

func TestProbeLearnsIperfPortOnlyWhileServerRuns(t *testing.T) {
	tests := []struct {
		name string
		obj  string
		want int
	}{
		{"running server is advertised", `{"mem":{},"iperf":{"running":true,"port":5201}}`, 5201},
		{"configured but dead server is not", `{"mem":{},"iperf":{"running":false,"port":5201}}`, 0},
		{"node build without iperf support", `{"mem":{}}`, 0},
		{"out-of-range port is ignored", `{"mem":{},"iperf":{"running":true,"port":70000}}`, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := probeIperfPort(t, tt.obj); got != tt.want {
				t.Fatalf("IperfPort = %d, want %d", got, tt.want)
			}
		})
	}
}

// The master decodes what a node's own Status marshals; renaming a tag on
// either side would silently stop every node from being offered for testing.
func TestProbeReadsWhatStatusMarshals(t *testing.T) {
	var st Status
	st.Iperf.Running, st.Iperf.Port = true, 5499
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if got := probeIperfPort(t, string(raw)); got != 5499 {
		t.Fatalf("IperfPort = %d, want 5499", got)
	}
}

func TestUpdateHeartbeatPersistsAndClearsIperfPort(t *testing.T) {
	_ = setupSettingMtlsDB(t)
	s := &NodeService{}
	n := &model.Node{Name: "iperf-node", Address: "1.2.3.4", Port: 2053, Scheme: "https", ApiToken: "t"}
	if err := database.GetDB().Create(n).Error; err != nil {
		t.Fatal(err)
	}
	load := func() int {
		var got model.Node
		if err := database.GetDB().First(&got, n.Id).Error; err != nil {
			t.Fatal(err)
		}
		return got.IperfPort
	}

	if err := s.UpdateHeartbeat(n.Id, HeartbeatPatch{Status: "online", LastHeartbeat: time.Now().Unix(), IperfPort: 5301}); err != nil {
		t.Fatal(err)
	}
	if got := load(); got != 5301 {
		t.Fatalf("IperfPort = %d after heartbeat, want 5301", got)
	}
	if err := s.UpdateHeartbeat(n.Id, HeartbeatPatch{Status: "online", LastHeartbeat: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	if got := load(); got != 0 {
		t.Fatalf("IperfPort = %d after the node stopped its server, want 0", got)
	}
}
