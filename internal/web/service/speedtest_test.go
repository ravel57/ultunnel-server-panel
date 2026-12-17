package service

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/dbtest"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/iperf"
	"github.com/mhsanaei/3x-ui/v3/internal/util/json_util"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

type measureCall struct {
	target  iperf.Target
	seconds int
}

type fakeMeasurer struct {
	mu    sync.Mutex
	calls []measureCall
	err   error
	gate  chan struct{}
}

func (f *fakeMeasurer) measure(_ context.Context, target iperf.Target, seconds int) (iperf.Measurement, error) {
	f.mu.Lock()
	f.calls = append(f.calls, measureCall{target, seconds})
	n := len(f.calls)
	f.mu.Unlock()
	if f.gate != nil {
		<-f.gate
	}
	if f.err != nil {
		return iperf.Measurement{}, f.err
	}
	return iperf.Measurement{UploadMbps: float64(100 * n), DownloadMbps: float64(200 * n)}, nil
}

func (f *fakeMeasurer) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func newSpeedtestFixture(t *testing.T) (*SpeedtestService, *fakeMeasurer, *time.Time) {
	t.Helper()
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "x-ui.db"))
	fake := &fakeMeasurer{}
	clock := time.Unix(1_700_000_000, 0)
	svc := NewSpeedtestService()
	svc.measure = fake.measure
	svc.now = func() time.Time { return clock }
	return svc, fake, &clock
}

func addNode(t *testing.T, n model.Node) model.Node {
	t.Helper()
	if n.Scheme == "" {
		n.Scheme = "https"
	}
	if n.Port == 0 {
		n.Port = 2053
	}
	enable := n.Enable
	if err := database.GetDB().Create(&n).Error; err != nil {
		t.Fatal(err)
	}
	// gorm's default:true would turn an explicit Enable=false into true on insert.
	if err := database.GetDB().Model(&n).Update("enable", enable).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSpeedtestServersListsOnlyReachableIperfNodes(t *testing.T) {
	svc, _, _ := newSpeedtestFixture(t)
	good := addNode(t, model.Node{Name: "fra", Address: "10.0.0.1", ApiToken: "t", Enable: true, Status: "online", IperfPort: 5201, Remark: "internal note"})
	addNode(t, model.Node{Name: "no-iperf", Address: "10.0.0.2", ApiToken: "t", Enable: true, Status: "online"})
	addNode(t, model.Node{Name: "offline", Address: "10.0.0.3", ApiToken: "t", Enable: true, Status: "offline", IperfPort: 5201})
	addNode(t, model.Node{Name: "disabled", Address: "10.0.0.4", ApiToken: "t", Enable: false, Status: "online", IperfPort: 5201})

	got, err := svc.Servers()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Id != good.Id || got[0].Name != "fra" {
		t.Fatalf("servers = %+v, want only %q", got, "fra")
	}
}

func TestSpeedtestRunTargetsTheNodeIperfPort(t *testing.T) {
	svc, fake, _ := newSpeedtestFixture(t)
	n := addNode(t, model.Node{Name: "fra", Address: "node.example.com", ApiToken: "t", Enable: true, Status: "online", IperfPort: 5301})

	res, err := svc.Run(context.Background(), n.Id, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := measureCall{iperf.Target{Host: "node.example.com", Port: 5301}, defaultSpeedtestSeconds}
	if len(fake.calls) != 1 || fake.calls[0] != want {
		t.Fatalf("calls = %+v, want [%+v]", fake.calls, want)
	}
	if res.Server.Name != "fra" || res.UploadMbps != 100 || res.DownloadMbps != 200 || res.DurationSeconds != defaultSpeedtestSeconds || res.Cached {
		t.Fatalf("result = %+v", res)
	}
}

func TestSpeedtestRunRejectsUnavailableServers(t *testing.T) {
	svc, fake, _ := newSpeedtestFixture(t)
	noIperf := addNode(t, model.Node{Name: "a", Address: "10.0.0.2", ApiToken: "t", Enable: true, Status: "online"})
	offline := addNode(t, model.Node{Name: "b", Address: "10.0.0.3", ApiToken: "t", Enable: true, Status: "offline", IperfPort: 5201})
	disabled := addNode(t, model.Node{Name: "c", Address: "10.0.0.4", ApiToken: "t", Enable: false, Status: "online", IperfPort: 5201})

	for name, id := range map[string]int{"no iperf": noIperf.Id, "offline": offline.Id, "disabled": disabled.Id, "unknown": 9999} {
		if _, err := svc.Run(context.Background(), id, 5); !errors.Is(err, ErrSpeedtestServerNotFound) {
			t.Errorf("%s: err = %v, want ErrSpeedtestServerNotFound", name, err)
		}
	}
	if fake.callCount() != 0 {
		t.Fatal("an unavailable server must never reach iperf3")
	}
}

func TestSpeedtestRunDurationBounds(t *testing.T) {
	svc, _, _ := newSpeedtestFixture(t)
	n := addNode(t, model.Node{Name: "fra", Address: "10.0.0.1", ApiToken: "t", Enable: true, Status: "online", IperfPort: 5201})

	for _, seconds := range []int{-1, maxSpeedtestSeconds + 1} {
		if _, err := svc.Run(context.Background(), n.Id, seconds); !errors.Is(err, ErrSpeedtestDuration) {
			t.Errorf("seconds=%d: err = %v, want ErrSpeedtestDuration", seconds, err)
		}
	}
	for _, seconds := range []int{1, maxSpeedtestSeconds} {
		if _, err := svc.Run(context.Background(), n.Id, seconds); err != nil {
			t.Errorf("seconds=%d: unexpected error %v", seconds, err)
		}
	}
}

func TestSpeedtestRunServesAFreshResultFromCache(t *testing.T) {
	svc, fake, clock := newSpeedtestFixture(t)
	n := addNode(t, model.Node{Name: "fra", Address: "10.0.0.1", ApiToken: "t", Enable: true, Status: "online", IperfPort: 5201})

	first, err := svc.Run(context.Background(), n.Id, 5)
	if err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(speedtestCacheTTL - time.Second)
	second, err := svc.Run(context.Background(), n.Id, 5)
	if err != nil {
		t.Fatal(err)
	}
	if fake.callCount() != 1 || !second.Cached || second.UploadMbps != first.UploadMbps || second.MeasuredAt != first.MeasuredAt {
		t.Fatalf("calls=%d second=%+v, want the first result replayed", fake.callCount(), second)
	}

	if _, err := svc.Run(context.Background(), n.Id, 3); err != nil || fake.callCount() != 2 {
		t.Fatalf("a different duration must be measured afresh (calls=%d err=%v)", fake.callCount(), err)
	}

	*clock = clock.Add(speedtestCacheTTL + time.Second)
	third, err := svc.Run(context.Background(), n.Id, 5)
	if err != nil {
		t.Fatal(err)
	}
	if fake.callCount() != 3 || third.Cached {
		t.Fatalf("calls=%d third=%+v, want a fresh measurement after the TTL", fake.callCount(), third)
	}
}

func TestSpeedtestRunDoesNotCacheFailures(t *testing.T) {
	svc, fake, _ := newSpeedtestFixture(t)
	n := addNode(t, model.Node{Name: "fra", Address: "10.0.0.1", ApiToken: "t", Enable: true, Status: "online", IperfPort: 5201})

	fake.err = errors.New("unable to connect to server: Connection refused")
	if _, err := svc.Run(context.Background(), n.Id, 5); err == nil || !errors.Is(err, fake.err) {
		t.Fatalf("err = %v, want the measurement error passed through", err)
	}
	fake.err = nil
	res, err := svc.Run(context.Background(), n.Id, 5)
	if err != nil || res.Cached {
		t.Fatalf("res=%+v err=%v, want a fresh retry after a failure", res, err)
	}
}

func TestSpeedtestRunAllowsOneTestPerNodeAtATime(t *testing.T) {
	svc, fake, _ := newSpeedtestFixture(t)
	fake.gate = make(chan struct{})
	a := addNode(t, model.Node{Name: "a", Address: "10.0.0.1", ApiToken: "t", Enable: true, Status: "online", IperfPort: 5201})
	b := addNode(t, model.Node{Name: "b", Address: "10.0.0.2", ApiToken: "t", Enable: true, Status: "online", IperfPort: 5201})

	done := make(chan error, 1)
	go func() {
		_, err := svc.Run(context.Background(), a.Id, 5)
		done <- err
	}()
	deadline := time.Now().Add(2 * time.Second)
	for fake.callCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	busy := make(chan error, 1)
	go func() {
		_, err := svc.Run(context.Background(), a.Id, 5)
		busy <- err
	}()
	select {
	case err := <-busy:
		if !errors.Is(err, ErrSpeedtestBusy) {
			t.Fatalf("second run on the same node: err = %v, want ErrSpeedtestBusy", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second run on a busy node blocked instead of failing fast")
	}
	// iperf3 serves one client at a time per server; other nodes are unaffected.
	other := make(chan error, 1)
	go func() {
		_, err := svc.Run(context.Background(), b.Id, 5)
		other <- err
	}()

	fake.gate <- struct{}{}
	fake.gate <- struct{}{}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-other; err != nil {
		t.Fatalf("a different node must not be blocked: %v", err)
	}
	if _, err := svc.Run(context.Background(), a.Id, 5); err != nil {
		t.Fatalf("node stayed locked after its test finished: %v", err)
	}
}

func saveTestSetting(t *testing.T, key, value string) {
	t.Helper()
	if err := database.GetDB().Create(&model.Setting{Key: key, Value: value}).Error; err != nil {
		t.Fatal(err)
	}
}

func requireIperf3(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("iperf3"); err != nil {
		t.Skip("iperf3 is not installed")
	}
}

func freeBasePort(t *testing.T, span int) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	base := l.Addr().(*net.TCPAddr).Port
	if base+span > 65535 {
		t.Skip("ephemeral port too high for the session range")
	}
	return base
}

func newSessionFixture(t *testing.T, maxSessions int) (*SpeedtestService, int) {
	t.Helper()
	svc, _, _ := newSpeedtestFixture(t)
	svc.sessions = iperf.NewSessions()
	t.Cleanup(svc.sessions.StopAll)
	base := freeBasePort(t, maxSessions)
	saveTestSetting(t, "iperfPort", strconv.Itoa(base))
	saveTestSetting(t, "iperfMaxSessions", strconv.Itoa(maxSessions))
	return svc, base
}

func TestSpeedtestOpenIperfSession(t *testing.T) {
	requireIperf3(t)
	svc, base := newSessionFixture(t, 4)

	got, err := svc.OpenIperfSession("panel.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got.Host != "panel.example.com" || got.Port <= base || got.Port > base+4 || got.ExpiresInSeconds <= 0 {
		t.Fatalf("session = %+v, want the request host and a port in %d..%d", got, base+1, base+4)
	}

	// A CDN-fronted sub domain does not proxy raw TCP, so the operator can pin another host.
	saveTestSetting(t, "iperfPublicHost", "speed.example.com")
	got, err = svc.OpenIperfSession("panel.example.com")
	if err != nil || got.Host != "speed.example.com" {
		t.Fatalf("session = %+v err=%v, want the configured public host", got, err)
	}
}

func TestSpeedtestOpenIperfSessionHandsOutDistinctPortsUntilFull(t *testing.T) {
	requireIperf3(t)
	svc, _ := newSessionFixture(t, 2)

	first, err := svc.OpenIperfSession("h")
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.OpenIperfSession("h")
	if err != nil {
		t.Fatal(err)
	}
	if first.Port == second.Port {
		t.Fatalf("both clients got port %d", first.Port)
	}
	if _, err := svc.OpenIperfSession("h"); !errors.Is(err, ErrSpeedtestIperfBusy) {
		t.Fatalf("err = %v, want ErrSpeedtestIperfBusy when the pool is full", err)
	}
}

func TestSpeedtestOpenIperfSessionWithoutIperf3(t *testing.T) {
	svc, _ := newSessionFixture(t, 2)
	t.Setenv("PATH", "")
	if _, err := svc.OpenIperfSession("h"); !errors.Is(err, ErrSpeedtestIperfUnavailable) {
		t.Fatalf("err = %v, want ErrSpeedtestIperfUnavailable", err)
	}
}

func TestInjectSpeedtestLoopbackRoutingUsesDedicatedOutbound(t *testing.T) {
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "x-ui.db"))
	saveTestSetting(t, "iperfPublicEnable", "true")
	saveTestSetting(t, "iperfPublicHost", "127.0.0.2")
	saveTestSetting(t, "iperfPort", "5201")
	saveTestSetting(t, "iperfMaxSessions", "16")

	cfg := &xray.Config{
		OutboundConfigs: json_util.RawMessage(`[{"protocol":"freedom","tag":"direct","settings":{"finalRules":[{"action":"block","ip":["geoip:private"]},{"action":"allow"}]}}]`),
		RouterConfig:    json_util.RawMessage(`{"rules":[{"type":"field","ip":["geoip:private"],"outboundTag":"blocked"}]}`),
	}
	(&XrayService{}).injectSpeedtestLoopbackRouting(cfg)

	var outbounds []map[string]any
	if err := json.Unmarshal(cfg.OutboundConfigs, &outbounds); err != nil {
		t.Fatal(err)
	}
	if len(outbounds) != 2 || outbounds[1]["tag"] != SpeedtestLoopbackOutboundTag {
		t.Fatalf("expected dedicated %q outbound, got %v", SpeedtestLoopbackOutboundTag, outbounds)
	}

	var routing struct {
		Rules []map[string]any `json:"rules"`
	}
	if err := json.Unmarshal(cfg.RouterConfig, &routing); err != nil {
		t.Fatal(err)
	}
	if len(routing.Rules) != 2 || routing.Rules[0]["outboundTag"] != SpeedtestLoopbackOutboundTag || routing.Rules[0]["port"] != "5202-5217" {
		t.Fatalf("unexpected routing rules: %+v", routing.Rules)
	}
}
