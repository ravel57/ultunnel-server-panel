package sub

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/iperf"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

type fakeSpeedtester struct {
	servers []service.SpeedtestServer
	result  *service.SpeedtestResult
	err     error
	gotID   int
	gotSecs int

	session    service.IperfSession
	sessionErr error
	gotHost    string
}

func (f *fakeSpeedtester) OpenIperfSession(host string) (service.IperfSession, error) {
	f.gotHost = host
	return f.session, f.sessionErr
}

func (f *fakeSpeedtester) Servers() ([]service.SpeedtestServer, error) { return f.servers, nil }

func (f *fakeSpeedtester) Run(_ context.Context, id, seconds int) (*service.SpeedtestResult, error) {
	f.gotID, f.gotSecs = id, seconds
	return f.result, f.err
}

func speedtestRouter(t *testing.T, st speedtester) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	registerSpeedtestRoutes(engine.Group("/sub/"), st, func(c *gin.Context) string { return c.Request.Host })
	return engine
}

func doRequest(engine *gin.Engine, method, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

func TestSpeedtestListServers(t *testing.T) {
	st := &fakeSpeedtester{servers: []service.SpeedtestServer{{Id: 3, Name: "fra"}}}
	rec := doRequest(speedtestRouter(t, st), http.MethodGet, "/sub/speedtest/servers")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if rec.Header().Get("Cache-Control") == "" {
		t.Error("a live server list must not be cached by intermediaries")
	}
	if got := strings.TrimSpace(rec.Body.String()); got != `{"servers":[{"id":3,"name":"fra"}]}` {
		t.Fatalf("body = %s", got)
	}
}

func TestSpeedtestListServersEmptyIsAnArray(t *testing.T) {
	rec := doRequest(speedtestRouter(t, &fakeSpeedtester{}), http.MethodGet, "/sub/speedtest/servers")
	if got := strings.TrimSpace(rec.Body.String()); got != `{"servers":[]}` {
		t.Fatalf("body = %s, want an empty array rather than null", got)
	}
}

func TestSpeedtestRunReturnsMeasurement(t *testing.T) {
	st := &fakeSpeedtester{result: &service.SpeedtestResult{
		Server:          service.SpeedtestServer{Id: 3, Name: "fra"},
		DurationSeconds: 7,
		Measurement:     iperf.Measurement{UploadMbps: 410.5, DownloadMbps: 655.25, UploadRetransmits: 2},
		MeasuredAt:      1700000000,
	}}
	rec := doRequest(speedtestRouter(t, st), http.MethodPost, "/sub/speedtest/servers/3/run?duration=7")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body)
	}
	if st.gotID != 3 || st.gotSecs != 7 {
		t.Fatalf("service got id=%d seconds=%d, want 3 and 7", st.gotID, st.gotSecs)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["uploadMbps"] != 410.5 || body["downloadMbps"] != 655.25 || body["uploadRetransmits"] != float64(2) ||
		body["durationSeconds"] != float64(7) || body["cached"] != false || body["measuredAt"] != float64(1700000000) {
		t.Fatalf("body = %v", body)
	}
	if srv, _ := body["server"].(map[string]any); srv["name"] != "fra" || len(srv) != 2 {
		t.Fatalf("server = %v, want only id and name", body["server"])
	}
}

func TestSpeedtestRunWithoutDurationLetsServiceChoose(t *testing.T) {
	st := &fakeSpeedtester{result: &service.SpeedtestResult{}}
	doRequest(speedtestRouter(t, st), http.MethodPost, "/sub/speedtest/servers/3/run")
	if st.gotSecs != 0 {
		t.Fatalf("seconds = %d, want 0 (service default)", st.gotSecs)
	}
}

func TestSpeedtestRunErrorMapping(t *testing.T) {
	tests := []struct {
		name       string
		target     string
		err        error
		wantStatus int
		wantRetry  bool
	}{
		{"unknown server", "/sub/speedtest/servers/3/run", service.ErrSpeedtestServerNotFound, http.StatusNotFound, false},
		{"bad duration from service", "/sub/speedtest/servers/3/run?duration=99", service.ErrSpeedtestDuration, http.StatusBadRequest, false},
		{"non numeric duration", "/sub/speedtest/servers/3/run?duration=abc", nil, http.StatusBadRequest, false},
		{"non numeric id", "/sub/speedtest/servers/x/run", nil, http.StatusNotFound, false},
		{"busy", "/sub/speedtest/servers/3/run", service.ErrSpeedtestBusy, http.StatusTooManyRequests, true},
		{"iperf3 missing", "/sub/speedtest/servers/3/run", iperf.ErrBinaryNotFound, http.StatusServiceUnavailable, false},
		{"measurement failed", "/sub/speedtest/servers/3/run", context.DeadlineExceeded, http.StatusBadGateway, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := &fakeSpeedtester{err: tt.err, result: &service.SpeedtestResult{}}
			rec := doRequest(speedtestRouter(t, st), http.MethodPost, tt.target)
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d (body %s)", rec.Code, tt.wantStatus, rec.Body)
			}
			if got := rec.Header().Get("Retry-After") != ""; got != tt.wantRetry {
				t.Fatalf("Retry-After present = %v, want %v", got, tt.wantRetry)
			}
		})
	}
}

func TestSpeedtestRunDoesNotLeakMeasurementErrors(t *testing.T) {
	st := &fakeSpeedtester{err: &plainError{"dial tcp 203.0.113.7:5201: connect: refused"}}
	rec := doRequest(speedtestRouter(t, st), http.MethodPost, "/sub/speedtest/servers/3/run")
	if strings.Contains(rec.Body.String(), "203.0.113.7") {
		t.Fatalf("node address leaked to a public caller: %s", rec.Body)
	}
}

type plainError struct{ msg string }

func (e *plainError) Error() string { return e.msg }

func TestSpeedtestRoutesFollowTheSettingAndCoexistWithSubscriptionRoutes(t *testing.T) {
	initSubDB(t)
	build := func(enabled bool) *gin.Engine {
		gin.SetMode(gin.TestMode)
		engine := gin.New()
		NewSUBController(engine.Group("/"), WithSUBPath("/sub/"), WithSUBSpeedtestEnabled(enabled))
		return engine
	}

	on := build(true)
	if rec := doRequest(on, http.MethodGet, "/sub/speedtest/servers"); rec.Code != http.StatusOK {
		t.Fatalf("enabled: status = %d, want 200", rec.Code)
	}
	off := build(false)
	for _, target := range []string{"/sub/someSubId", "/sub/someSubId/hwid-status", "/sub/speedtest"} {
		if got, want := doRequest(on, http.MethodGet, target).Code, doRequest(off, http.MethodGet, target).Code; got != want {
			t.Fatalf("%s: status %d with speedtest routes, %d without: they shadow subscription routes", target, got, want)
		}
	}

	if rec := doRequest(off, http.MethodGet, "/sub/speedtest/servers"); strings.Contains(rec.Body.String(), `"servers"`) {
		t.Fatalf("disabled: the public speed-test API is still served: %s", rec.Body)
	}
}

func TestSpeedtestIperfSessionHandler(t *testing.T) {
	st := &fakeSpeedtester{session: service.IperfSession{Host: "panel.example.com", Port: 5203, ExpiresInSeconds: 60}}
	engine := speedtestRouter(t, st)
	req := httptest.NewRequest(http.MethodPost, "/sub/speedtest/iperf/session", nil)
	req.Host = "sub.example.com"
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body)
	}
	if got := strings.TrimSpace(rec.Body.String()); got != `{"host":"panel.example.com","port":5203,"expiresInSeconds":60}` {
		t.Fatalf("body = %s", got)
	}
	if st.gotHost != "sub.example.com" {
		t.Fatalf("service got host %q, want the host the client dialed", st.gotHost)
	}
}

func TestSpeedtestIperfSessionAllocatesOnlyOnPost(t *testing.T) {
	st := &fakeSpeedtester{}
	rec := doRequest(speedtestRouter(t, st), http.MethodGet, "/sub/speedtest/iperf/session")
	if rec.Code == http.StatusOK || st.gotHost != "" {
		t.Fatalf("GET status = %d: a link prefetch must not start an iperf3 server", rec.Code)
	}
}

func TestSpeedtestIperfSessionErrorMapping(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantRetry  bool
	}{
		{"pool full", service.ErrSpeedtestIperfBusy, http.StatusTooManyRequests, true},
		{"iperf3 missing", service.ErrSpeedtestIperfUnavailable, http.StatusServiceUnavailable, false},
		{"unexpected", context.DeadlineExceeded, http.StatusInternalServerError, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := doRequest(speedtestRouter(t, &fakeSpeedtester{sessionErr: tt.err}), http.MethodPost, "/sub/speedtest/iperf/session")
			if rec.Code != tt.wantStatus || (rec.Header().Get("Retry-After") != "") != tt.wantRetry {
				t.Fatalf("status = %d retry-after=%q, want %d (retry %v)", rec.Code, rec.Header().Get("Retry-After"), tt.wantStatus, tt.wantRetry)
			}
		})
	}
}

// Drives the real wiring: the controller's own speedtest service opens sessions
// and several real iperf3 clients measure at once through what the API returns.
func TestSpeedtestIperfSessionsServeConcurrentClients(t *testing.T) {
	if _, err := exec.LookPath("iperf3"); err != nil {
		t.Skip("iperf3 is not installed")
	}
	initSubDB(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	if base+8 > 65535 {
		t.Skip("ephemeral port too high for the session range")
	}
	for key, value := range map[string]string{"iperfPort": strconv.Itoa(base), "iperfMaxSessions": "3"} {
		if err := database.GetDB().Create(&model.Setting{Key: key, Value: value}).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(iperf.GetSessions().StopAll)

	gin.SetMode(gin.TestMode)
	engine := gin.New()
	NewSUBController(engine.Group("/"), WithSUBPath("/sub/"), WithSUBSpeedtestEnabled(true))

	const clients = 3
	var wg sync.WaitGroup
	results := make([]string, clients)
	for i := range clients {
		req := httptest.NewRequest(http.MethodPost, "/sub/speedtest/iperf/session", nil)
		req.Host = "127.0.0.1:2096"
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("client %d: status = %d body=%s", i, rec.Code, rec.Body)
		}
		var session service.IperfSession
		if err := json.Unmarshal(rec.Body.Bytes(), &session); err != nil {
			t.Fatal(err)
		}
		if session.Host != "127.0.0.1" {
			t.Fatalf("host = %q, want the dialed host", session.Host)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := exec.Command("iperf3", "-c", session.Host, "-p", strconv.Itoa(session.Port), "-t", "2", "-J").Output()
			if err != nil {
				results[i] = "error: " + err.Error() + " " + string(out)
				return
			}
			if strings.Contains(string(out), "sum_received") {
				results[i] = "ok"
			}
		}()
	}
	wg.Wait()
	for i, r := range results {
		if r != "ok" {
			t.Errorf("client %d: %s", i, r)
		}
	}
}

// An app only knows its subscription URL, whichever format it imported, so the
// session endpoint must sit next to every subscription path: <base>/speedtest/iperf/session.
func TestSpeedtestSessionIsReachableFromEverySubscriptionPath(t *testing.T) {
	initSubDB(t)
	t.Cleanup(iperf.GetSessions().StopAll)
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	NewSUBController(engine.Group("/"),
		WithSUBPath("/sub/"), WithSUBJsonEnabled(true), WithSUBClashEnabled(true), WithSUBSpeedtestEnabled(true))

	for _, base := range []string{"/sub/", "/json/", "/clash/", subMihomoPath, subClashLegacyPath} {
		rec := doRequest(engine, http.MethodPost, base+"speedtest/iperf/session")
		// 200 when iperf3 is installed, 503 when not: both prove the route exists here.
		if rec.Code != http.StatusOK && rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: status = %d, want the session endpoint to be mounted (200 or 503)", base, rec.Code)
		}
	}
}
