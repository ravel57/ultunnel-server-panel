package tuic

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/quic-go/quic-go"
)

func dialAndAuthenticateTUIC(t *testing.T, ctx context.Context, serverAddr string, clientUUID uuid.UUID, password string) *quic.Conn {
	t.Helper()
	conn, err := quic.DialAddr(ctx, serverAddr, &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3"},
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatalf("quic.DialAddr failed: %v", err)
	}
	tlsState := conn.ConnectionState().TLS
	token, err := tlsState.ExportKeyingMaterial(string(clientUUID[:]), []byte(password), 32)
	if err != nil {
		_ = conn.CloseWithError(0, "")
		t.Fatalf("ExportKeyingMaterial failed: %v", err)
	}
	uniStream, err := conn.OpenUniStreamSync(ctx)
	if err != nil {
		_ = conn.CloseWithError(0, "")
		t.Fatalf("OpenUniStreamSync failed: %v", err)
	}
	authPayload := make([]byte, 2+16+32)
	authPayload[0] = ProtocolVersion
	authPayload[1] = CmdAuthenticate
	copy(authPayload[2:18], clientUUID[:])
	copy(authPayload[18:50], token)
	if _, err := uniStream.Write(authPayload); err != nil {
		_ = conn.CloseWithError(0, "")
		t.Fatalf("write auth payload failed: %v", err)
	}
	_ = uniStream.Close()
	return conn
}

func assertTUICEcho(t *testing.T, ctx context.Context, conn *quic.Conn, msg string) {
	t.Helper()
	biStream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("OpenStreamSync failed: %v", err)
	}
	defer biStream.Close()

	var buf bytes.Buffer
	buf.WriteByte(ProtocolVersion)
	buf.WriteByte(CmdConnect)
	if err := WriteAddress(&buf, &Address{Type: AddrTypeIPv4, IP: net.ParseIP("1.1.1.1"), Port: 80}); err != nil {
		t.Fatalf("WriteAddress failed: %v", err)
	}
	if _, err := biStream.Write(buf.Bytes()); err != nil {
		t.Fatalf("write connect failed: %v", err)
	}
	if _, err := biStream.Write([]byte(msg)); err != nil {
		t.Fatalf("write payload failed: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(biStream, got); err != nil {
		t.Fatalf("read echo failed: %v", err)
	}
	if string(got) != msg {
		t.Fatalf("echo = %q, want %q", got, msg)
	}
}

func TestServer_DeviceClientEvictsPreviousQUICSession(t *testing.T) {
	certPEM, keyPEM := generateTestCert(t)
	deviceEmail := "ultd-deadbeef1234-tuic"
	socksAddr, socksCleanup := startMockSocks5Server(t, deviceEmail, "mock-socks-pass")
	defer socksCleanup()

	clientUUID := uuid.New()
	password := "device-secret"
	server, err := NewServer(Instance{
		Id:                    1,
		Tag:                   "tuic-device-guard",
		Listen:                "127.0.0.1",
		Port:                  0,
		Certificate:           string(certPEM),
		PrivateKey:            string(keyPEM),
		CongestionControl:     "bbr",
		ALPN:                  []string{"h3"},
		MaxIdleTime:           10,
		AuthenticationTimeout: 2,
		Clients: []TuicClientSettings{{
			UUID:     clientUUID.String(),
			Password: password,
			Email:    deviceEmail,
		}},
	}, &SocksRelay{Addr: socksAddr, Password: "mock-socks-pass"})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	serverAddr := server.packetConn.LocalAddr().String()

	// Session 1 connects and works normally.
	conn1 := dialAndAuthenticateTUIC(t, ctx, serverAddr, clientUUID, password)
	defer conn1.CloseWithError(0, "")
	assertTUICEcho(t, ctx, conn1, "session-one")

	// Session 2 authenticates with the same ultd-* profile -> accepted seamlessly,
	// while session 1 is superseded and closed.
	conn2 := dialAndAuthenticateTUIC(t, ctx, serverAddr, clientUUID, password)
	defer conn2.CloseWithError(0, "")
	assertTUICEcho(t, ctx, conn2, "session-two")

	select {
	case <-conn1.Context().Done():
		// Expected: session 1 was evicted when session 2 authenticated.
	case <-time.After(2 * time.Second):
		t.Fatal("expected previous ultd-* QUIC session to be closed when a new session authenticated")
	}
}

func TestServer_LegacyClientAllowsConcurrentQUICSessions(t *testing.T) {
	certPEM, keyPEM := generateTestCert(t)
	legacyEmail := "alice-tuic"
	socksAddr, socksCleanup := startMockSocks5Server(t, legacyEmail, "mock-socks-pass")
	defer socksCleanup()

	clientUUID := uuid.New()
	password := "legacy-secret"
	server, err := NewServer(Instance{
		Id:                    2,
		Tag:                   "tuic-legacy",
		Listen:                "127.0.0.1",
		Port:                  0,
		Certificate:           string(certPEM),
		PrivateKey:            string(keyPEM),
		CongestionControl:     "bbr",
		ALPN:                  []string{"h3"},
		MaxIdleTime:           10,
		AuthenticationTimeout: 2,
		Clients: []TuicClientSettings{{
			UUID:     clientUUID.String(),
			Password: password,
			Email:    legacyEmail,
		}},
	}, &SocksRelay{Addr: socksAddr, Password: "mock-socks-pass"})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	serverAddr := server.packetConn.LocalAddr().String()

	conn1 := dialAndAuthenticateTUIC(t, ctx, serverAddr, clientUUID, password)
	defer conn1.CloseWithError(0, "")
	assertTUICEcho(t, ctx, conn1, "legacy-one")

	conn2 := dialAndAuthenticateTUIC(t, ctx, serverAddr, clientUUID, password)
	defer conn2.CloseWithError(0, "")
	assertTUICEcho(t, ctx, conn2, "legacy-two")

	// Session 1 must still be alive for non-ultd legacy users.
	assertTUICEcho(t, ctx, conn1, "legacy-one-still-alive")
}
