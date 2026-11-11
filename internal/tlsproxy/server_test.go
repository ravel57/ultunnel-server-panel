package tlsproxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	anytls "github.com/anytls/sing-anytls"
	"github.com/quic-go/quic-go/http3"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	shadowtls "github.com/sagernet/sing-shadowtls"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/mhsanaei/3x-ui/v3/internal/tuic"
)

type testRelay struct{ users chan string }

func (r *testRelay) DialTCP(ctx context.Context, user string, dst *tuic.Address) (net.Conn, error) {
	r.users <- user
	return (&net.Dialer{}).DialContext(ctx, "tcp", dst.String())
}

func (r *testRelay) DialUDP(context.Context, string) (*tuic.SocksUDPSession, error) {
	return nil, fmt.Errorf("unexpected UDP")
}

func serverFixture(t *testing.T) (Instance, *tls.Config, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	priv := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return Instance{Listen: "127.0.0.1", Settings: Settings{Certificate: string(cert), PrivateKey: string(priv), Clients: []Client{{Email: "alice", Password: "secret"}}}}, &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}, echo.Addr().String()
}

func TestAnyTLSAuthenticatedMultiplexedTraffic(t *testing.T) {
	inst, config, target := serverFixture(t)
	inst.Protocol = "anytls"
	relay := &testRelay{users: make(chan string, 8)}
	server := NewServer(inst, relay)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := anytls.NewClient(ctx, anytls.ClientConfig{Password: "secret", Logger: logger.NOP(), IdleSessionCheckInterval: time.Minute, IdleSessionTimeout: time.Minute, DialOut: func(ctx context.Context) (net.Conn, error) {
		return (&tls.Dialer{Config: config}).DialContext(ctx, "tcp", server.listener.Addr().String())
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, payload := range []string{"first authenticated stream", "second independent stream"} {
		conn, err := client.CreateProxy(ctx, M.ParseSocksaddr(target))
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err = conn.Write([]byte(payload)); err != nil {
			t.Fatal(err)
		}
		data := make([]byte, len(payload))
		if _, err = io.ReadFull(conn, data); err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		if string(data) != payload {
			t.Fatalf("payload=%q", data)
		}
		select {
		case user := <-relay.users:
			if user != "alice" {
				t.Fatalf("routing identity=%q", user)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func TestTrustTunnelHTTP2AndHTTP3(t *testing.T) {
	for _, h3 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http3=%v", h3), func(t *testing.T) {
			inst, config, target := serverFixture(t)
			inst.Protocol = "trusttunnel"
			inst.HTTP3 = h3
			relay := &testRelay{users: make(chan string, 8)}
			server := NewServer(inst, relay)
			if err := server.Start(); err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			var transport http.RoundTripper
			if h3 {
				tr := &http3.Transport{TLSClientConfig: config}
				defer tr.Close()
				transport = tr
			} else {
				tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: config}
				defer tr.CloseIdleConnections()
				transport = tr
			}
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			endpoint := &url.URL{Scheme: "https", Host: server.listener.Addr().String()}
			for _, test := range []struct {
				authority, password string
				status              int
			}{{"_check", "wrong", 407}, {"_check", "secret", 200}, {"_icmp", "secret", 501}} {
				req := &http.Request{Method: http.MethodConnect, URL: endpoint, Host: test.authority, Header: make(http.Header)}
				req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:"+test.password)))
				res, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = res.Body.Close()
				if res.StatusCode != test.status {
					t.Fatalf("status=%d want %d", res.StatusCode, test.status)
				}
			}
			reader, writer := io.Pipe()
			defer writer.Close()
			req := &http.Request{Method: http.MethodConnect, URL: endpoint, Host: target, Header: make(http.Header), Body: reader}
			req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:secret")))
			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT=%d", res.StatusCode)
			}
			payload := []byte("bidirectional authenticated tunnel")
			go func() { _, _ = writer.Write(payload) }()
			data := make([]byte, len(payload))
			if _, err = io.ReadFull(res.Body, data); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data, payload) {
				t.Fatalf("payload=%q", data)
			}
			if user := <-relay.users; user != "alice" {
				t.Fatalf("routing identity=%q", user)
			}
		})
	}
}

func TestTrustDatagramRejectsTruncatedAndOversizedFrames(t *testing.T) {
	for _, length := range []uint32{0, 36, 37 + 255 + 65508, 0xffffffff} {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], length)
		_, err := readTrustDatagram(bytes.NewReader(b[:]))
		want := fmt.Sprintf("invalid TrustTunnel UDP frame size %d", length)
		if err == nil || err.Error() != want {
			t.Fatalf("length %d: %v", length, err)
		}
	}
	var frame [41]byte
	binary.BigEndian.PutUint32(frame[:4], 37)
	frame[40] = 1
	if _, err := readTrustDatagram(bytes.NewReader(frame[:])); err == nil || err.Error() != "invalid TrustTunnel UDP application name or payload" {
		t.Fatalf("truncated app name: %v", err)
	}
}

func TestShadowTLSv3EncryptedInnerStream(t *testing.T) {
	inst, clientTLS, target := serverFixture(t)
	certificate, err := inst.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	certificate.MinVersion = tls.VersionTLS13
	front, err := tls.Listen("tcp", "127.0.0.1:0", certificate)
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	go func() {
		for {
			conn, err := front.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
		}
	}()
	inst.Protocol = "shadowtls"
	inst.HandshakeServer = front.Addr().String()
	inst.ShadowsocksPassword = "inner-secret"
	relay := &testRelay{users: make(chan string, 1)}
	server := NewServer(inst, relay)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := shadowtls.NewClient(shadowtls.ClientConfig{Version: 3, Password: "secret", StrictMode: true, Server: M.ParseSocksaddr(server.listener.Addr().String()), TLSHandshake: shadowtls.DefaultTLSHandshakeFunc("secret", clientTLS), Logger: logger.NOP()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	method, err := shadowaead.New("chacha20-ietf-poly1305", nil, "inner-secret")
	if err != nil {
		t.Fatal(err)
	}
	inner, err := method.DialConn(conn, M.ParseSocksaddr(target))
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("encrypted inside ShadowTLS v3")
	if _, err = inner.Write(payload); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, len(payload))
	if _, err = io.ReadFull(inner, data); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, payload) {
		t.Fatalf("payload=%q", data)
	}
	if user := <-relay.users; user != "alice" {
		t.Fatalf("identity=%q", user)
	}
}

func TestConcurrentIPLimitReleasesSlots(t *testing.T) {
	inst := Instance{Settings: Settings{Clients: []Client{{Email: "alice", LimitIP: 1}}}}
	server := NewServer(inst, nil)
	defer server.Close()
	release, err := server.acquireIP("alice", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	second, err := server.acquireIP("alice", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = server.acquireIP("alice", "192.0.2.2"); err == nil || err.Error() != "client concurrent IP limit reached" {
		t.Fatalf("second source admitted: %v", err)
	}
	release()
	release()
	if _, err = server.acquireIP("alice", "192.0.2.2"); err == nil {
		t.Fatal("releasing one stream removed another stream's IP reservation")
	}
	second()
	next, err := server.acquireIP("alice", "192.0.2.2")
	if err != nil {
		t.Fatal(err)
	}
	next()
}

func TestManagerRevocationClosesEstablishedAnyTLSStream(t *testing.T) {
	inst, config, target := serverFixture(t)
	inst.Protocol = "anytls"
	inst.ID = 1
	server := NewServer(inst, &testRelay{users: make(chan string, 8)})
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	manager := &Manager{servers: map[int]managed{1: {server: server}}}
	defer manager.StopAll()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := anytls.NewClient(ctx, anytls.ClientConfig{Password: "secret", Logger: logger.NOP(), IdleSessionCheckInterval: time.Minute, IdleSessionTimeout: time.Minute, DialOut: func(ctx context.Context) (net.Conn, error) {
		return (&tls.Dialer{Config: config}).DialContext(ctx, "tcp", server.listener.Addr().String())
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := client.CreateProxy(ctx, M.ParseSocksaddr(target))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = conn.Write([]byte("before")); err != nil {
		t.Fatal(err)
	}
	var reply [6]byte
	if _, err = io.ReadFull(conn, reply[:]); err != nil {
		t.Fatal(err)
	}
	if string(reply[:]) != "before" {
		t.Fatalf("reply=%q", reply)
	}
	inst.Clients = nil
	if err = manager.Ensure(inst); err != nil {
		t.Fatal(err)
	}
	_, err = conn.Read(reply[:])
	if err == nil {
		t.Fatal("revoked session remained open")
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatalf("revocation waited for client timeout: %v", err)
	}
}
