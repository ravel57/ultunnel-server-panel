package service

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/tlsproxy"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/tuic"
)

func TestTLSProxyRelayRoutesAndAccountsBothDirections(t *testing.T) {
	setupBulkDB(t)
	certificate, key := writeTestCertificate(t)
	client := model.Client{Email: "tls-user@test", Password: "credential", Enable: true}
	settings := string(mustJSON(t, map[string]any{"certificate": certificate, "private_key": key, "clients": []model.Client{client}}))
	ib := mkInbound(t, freeLoopbackPort(t), model.AnyTLS, settings)
	if err := (&ClientService{}).SyncInbound(nil, ib.Id, []model.Client{client}); err != nil {
		t.Fatal(err)
	}
	marker := startTuicRouteMarker(t, "tlsproxy")
	template := map[string]any{
		"log": map[string]any{"loglevel": "error", "access": "none"}, "stats": map[string]any{},
		"policy":    map[string]any{"levels": map[string]any{"0": map[string]any{"statsUserUplink": true, "statsUserDownlink": true}}},
		"outbounds": []any{map[string]any{"tag": "blocked", "protocol": "blackhole"}, map[string]any{"tag": "identified", "protocol": "freedom", "settings": map[string]any{"redirect": marker}}},
		"routing":   map[string]any{"rules": []any{map[string]any{"type": "field", "user": []string{client.Email}, "inboundTag": []string{ib.Tag}, "outboundTag": "identified"}}},
	}
	if err := (&SettingService{}).saveSetting("xrayTemplateConfig", string(mustJSON(t, template))); err != nil {
		t.Fatal(err)
	}
	cfg, err := (&XrayService{}).GetXrayConfig()
	if err != nil {
		t.Fatal(err)
	}
	var parsed conf.Config
	if err = json.Unmarshal(mustJSON(t, cfg), &parsed); err != nil {
		t.Fatal(err)
	}
	built, err := parsed.Build()
	if err != nil {
		t.Fatal(err)
	}
	instance, err := core.New(built)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if err = instance.Start(); err != nil {
		t.Fatal(err)
	}
	relay := &tuic.SocksRelay{Addr: net.JoinHostPort("127.0.0.1", strconv.Itoa(tuic.SOCKSPortForInbound(ib.Id))), Password: tuic.SocksPassword()}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := relay.DialTCP(ctx, client.Email, &tuic.Address{Type: tuic.AddrTypeDomain, Host: "route.invalid", Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = conn.Write([]byte(tuicRoutingProbe)); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len("tlsproxy:"+tuicRoutingProbe))
	if _, err = io.ReadFull(conn, reply); err != nil {
		t.Fatal(err)
	}
	if string(reply) != "tlsproxy:"+tuicRoutingProbe {
		t.Fatalf("route response=%q", reply)
	}
	manager := instance.GetFeature(stats.ManagerType()).(stats.Manager)
	up := manager.GetCounter("user>>>" + client.Email + ">>>traffic>>>uplink")
	down := manager.GetCounter("user>>>" + client.Email + ">>>traffic>>>downlink")
	if up == nil || down == nil || up.Value() != int64(len(tuicRoutingProbe)) || down.Value() != int64(len("tlsproxy:"+tuicRoutingProbe)) {
		t.Fatalf("per-user traffic not counted exactly once: up=%v down=%v", up, down)
	}

	_ = conn.Close()
	trust := tlsproxy.Instance{ID: ib.Id, Protocol: model.TrustTunnel, Listen: "127.0.0.1", Port: freeLoopbackPort(t), Settings: tlsproxy.Settings{Certificate: certificate, PrivateKey: key, Clients: []tlsproxy.Client{{Email: client.Email, Password: client.Password}}}}
	server := tlsproxy.NewServer(trust, relay)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	pem, err := os.ReadFile(certificate)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	transport := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "golden-fixture.test", MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	reader, writer := io.Pipe()
	defer writer.Close()
	request := &http.Request{Method: http.MethodConnect, URL: &url.URL{Scheme: "https", Host: trust.Address()}, Host: "_udp2", Header: make(http.Header), Body: reader}
	request.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(client.Email+":"+client.Password)))
	response, err := httpClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("UDP CONNECT=%d", response.StatusCode)
	}
	frame := make([]byte, 41+len(tuicRoutingProbe))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(frame)-4))
	copy(frame[16:20], []byte{10, 0, 0, 1})
	binary.BigEndian.PutUint16(frame[20:22], 12345)
	copy(frame[34:38], []byte{203, 0, 113, 1})
	binary.BigEndian.PutUint16(frame[38:40], 53)
	copy(frame[41:], tuicRoutingProbe)
	go func() { _, _ = writer.Write(frame) }()
	var prefix [4]byte
	if _, err = io.ReadFull(response.Body, prefix[:]); err != nil {
		t.Fatal(err)
	}
	if size := binary.BigEndian.Uint32(prefix[:]); size != 36+uint32(len("tlsproxy:"+tuicRoutingProbe)) {
		t.Fatalf("UDP reply frame size=%d", size)
	}
	udpReply := make([]byte, 36+len("tlsproxy:"+tuicRoutingProbe))
	if _, err = io.ReadFull(response.Body, udpReply); err != nil {
		t.Fatal(err)
	}
	if string(udpReply[36:]) != "tlsproxy:"+tuicRoutingProbe {
		t.Fatalf("UDP route response=%q", udpReply[36:])
	}
	if binary.BigEndian.Uint16(udpReply[34:36]) != 12345 {
		t.Fatalf("UDP source port not restored: %v", udpReply[34:36])
	}
	if up.Value() != 2*int64(len(tuicRoutingProbe)) || down.Value() != 2*int64(len("tlsproxy:"+tuicRoutingProbe)) {
		t.Fatalf("UDP traffic not attributed exactly once: up=%d down=%d", up.Value(), down.Value())
	}
	_ = response.Body.Close()
	_ = writer.Close()
	if err := database.GetDB().Model(&model.Inbound{}).Where("id = ?", ib.Id).Update("enable", false).Error; err != nil {
		t.Fatal(err)
	}
	desired, err := (&InboundService{}).DesiredTLSProxyInstances()
	if err != nil {
		t.Fatal(err)
	}
	if len(desired) != 0 {
		t.Fatalf("disabled inbound still desired: %+v", desired)
	}
}

func TestTLSProxyRejectsDuplicateCredentialsOnClientAttach(t *testing.T) {
	setupBulkDB(t)
	ib := mkInbound(t, 443, model.AnyTLS, `{"certificate":"cert","private_key":"key","clients":[]}`)
	svc := &ClientService{}
	if err := svc.SyncInbound(nil, ib.Id, []model.Client{{Email: "first", Password: "same", Enable: true}}); err != nil {
		t.Fatal(err)
	}
	err := svc.validateProtocolClients(database.GetDB(), model.AnyTLS, ib.Id, []model.Client{{Email: "second", Password: "same", Enable: true}}, nil, false)
	if err == nil || err.Error() != "duplicate password cannot identify a TLS proxy client" {
		t.Fatalf("ambiguous attach accepted: %v", err)
	}
}

func TestTLSProxyDepletedSiblingIsNotAuthenticated(t *testing.T) {
	setupBulkDB(t)
	a, _ := seedDepletedOnSibling(t, model.AnyTLS, 23342, `{"certificate":"cert","private_key":"key","clients":[{"email":"d","password":"depleted","enable":true},{"email":"h","password":"healthy","enable":true}]}`)
	desired, err := (&InboundService{}).DesiredTLSProxyInstances()
	if err != nil {
		t.Fatal(err)
	}
	for _, inst := range desired {
		if inst.ID == a.Id {
			if len(inst.Clients) != 1 || inst.Clients[0].Email != "h" {
				t.Fatalf("depleted client served: %+v", inst.Clients)
			}
			return
		}
	}
	t.Fatal("healthy inbound missing")
}

func TestTLSProxyNodeVersionGate(t *testing.T) {
	setupBulkDB(t)
	node := model.Node{Name: "node", PanelVersion: "3.11.0"}
	if err := database.GetDB().Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	for _, protocol := range []model.Protocol{model.AnyTLS, model.ShadowTLS, model.TrustTunnel} {
		err := checkNodeCanHostProtocol(database.GetDB(), node.Id, protocol)
		if err == nil || !strings.Contains(err.Error(), "need v3.12.0 or newer") {
			t.Fatalf("old node accepted %s: %v", protocol, err)
		}
	}
	if err := database.GetDB().Model(&node).Update("panel_version", "3.12.0").Error; err != nil {
		t.Fatal(err)
	}
	for _, protocol := range []model.Protocol{model.AnyTLS, model.ShadowTLS, model.TrustTunnel} {
		if err := checkNodeCanHostProtocol(database.GetDB(), node.Id, protocol); err != nil {
			t.Fatal(err)
		}
	}
}
