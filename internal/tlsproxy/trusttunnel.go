package tlsproxy

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/mhsanaei/3x-ui/v3/internal/web/network"

	"github.com/mhsanaei/3x-ui/v3/internal/tuic"
)

func (s *Server) startTrustTunnel() error {
	config, err := s.inst.TLSConfig()
	if err != nil {
		return err
	}
	config.NextProtos = []string{"h2"}
	if s.inst.Protocol == "naive" {
		config.NextProtos = append(config.NextProtos, "http/1.1")
	}
	listener, err := (&net.ListenConfig{}).Listen(s.ctx, "tcp", s.inst.Address())
	if err != nil {
		return err
	}
	s.listener = listener
	handler := http.HandlerFunc(s.serveTrustTunnel)
	if s.inst.Protocol == "naive" {
		handler = s.serveNaive
	}
	server := &http.Server{TLSConfig: config, Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10, BaseContext: func(net.Listener) context.Context { return s.ctx }}

	server.Protocols = new(http.Protocols)
	server.Protocols.SetHTTP2(true)
	if s.inst.Protocol == "naive" {
		server.Protocols.SetHTTP1(true)
	}
	server.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: 128, MaxReceiveBufferPerStream: 131072}

	var h3 *http3.Server
	var udp net.PacketConn
	if s.inst.HTTP3 {
		udp, err = (&net.ListenConfig{}).ListenPacket(s.ctx, "udp", listener.Addr().String())
		if err != nil {
			_ = listener.Close()
			return err
		}
		h3 = &http3.Server{TLSConfig: config.Clone(), Handler: server.Handler, MaxHeaderBytes: 16 << 10, IdleTimeout: 2 * time.Minute}
	}
	s.closeHTTP = func() error {
		_ = server.Close()
		if h3 != nil {
			_ = h3.Close()
			_ = udp.Close()
		}
		return nil
	}
	s.running.Store(true)
	s.wg.Add(1)
	go func() {
		defer s.running.Store(false)
		defer s.wg.Done()
		network.ServeHTTP(server, tls.NewListener(listener, config), s.inst.String())
	}()
	if h3 != nil {
		s.wg.Add(1)
		go func() { defer s.running.Store(false); defer s.wg.Done(); network.ServeHTTP3(h3, udp, s.inst.String()) }()
	}
	return nil
}

func (s *Server) trustUser(r *http.Request) (string, bool) {
	scheme, value, ok := strings.Cut(r.Header.Get("Proxy-Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return "", false
	}
	username, password, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return "", false
	}
	hash := sha256.Sum256([]byte(password))
	for _, c := range s.inst.Clients {
		expected := sha256.Sum256([]byte(c.Password))
		if c.Email == username && subtle.ConstantTimeCompare(hash[:], expected[:]) == 1 {
			return c.Email, true
		}
	}
	return "", false
}

func (s *Server) serveTrustTunnel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect || r.ProtoMajor < 2 {
		http.NotFound(w, r)
		return
	}
	user, ok := s.trustUser(r)
	if !ok {
		w.Header().Set("Proxy-Authenticate", `Basic realm="proxy"`)
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	switch r.Host {
	case "_check":
		w.WriteHeader(http.StatusOK)
		return
	case "_udp2":
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		release, err := s.acquireSession(user, ip, cancel)
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		defer release()
		s.serveTrustUDP(ctx, user, w, r)
		return
	case "_icmp":
		w.WriteHeader(http.StatusNotImplemented)
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	release, err := s.acquireSession(user, ip, cancel)
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	defer release()
	destination := M.ParseSocksaddr(r.Host)
	if !destination.IsValid() || destination.Port == 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	upstream, err := s.relay.DialTCP(ctx, user, relayAddress(destination))
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	stopUpstream := context.AfterFunc(ctx, func() { _ = upstream.Close(); _ = r.Body.Close() })
	defer stopUpstream()
	w.WriteHeader(http.StatusOK)
	flush := http.NewResponseController(w)
	if err := flush.Flush(); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(upstream, r.Body)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = upstream.Close()
		}
	}()
	_, _ = io.Copy(flushWriter{w, flush}, upstream)
	_ = r.Body.Close()
	_ = upstream.Close()
	<-done
}

type flushWriter struct {
	io.Writer
	controller *http.ResponseController
}

func (w flushWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if err == nil {
		err = w.controller.Flush()
	}
	return n, err
}

type trustDatagram struct {
	source, destination netip.AddrPort
	payload             []byte
}

func readTrustDatagram(r io.Reader) (trustDatagram, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return trustDatagram{}, err
	}
	size := binary.BigEndian.Uint32(prefix[:])
	if size < 37 || size > 37+255+65507 {
		return trustDatagram{}, fmt.Errorf("invalid TrustTunnel UDP frame size %d", size)
	}
	frame := make([]byte, int(size))
	if _, err := io.ReadFull(r, frame); err != nil {
		return trustDatagram{}, err
	}
	offset := 37 + int(frame[36])
	if offset > len(frame) || len(frame)-offset > 65507 {
		return trustDatagram{}, fmt.Errorf("invalid TrustTunnel UDP application name or payload")
	}
	return trustDatagram{source: netip.AddrPortFrom(trustIP(frame[:16]), binary.BigEndian.Uint16(frame[16:18])), destination: netip.AddrPortFrom(trustIP(frame[18:34]), binary.BigEndian.Uint16(frame[34:36])), payload: frame[offset:]}, nil
}

func trustIP(raw []byte) netip.Addr {
	var bytes [16]byte
	copy(bytes[:], raw)
	addr := netip.AddrFrom16(bytes)
	if !addr.IsLoopback() {
		zero := true
		for _, b := range bytes[:12] {
			zero = zero && b == 0
		}
		if zero {
			return netip.AddrFrom4([4]byte(bytes[12:]))
		}
	}
	return addr
}

func putTrustIP(dst []byte, addr netip.Addr) {
	clear(dst)
	if addr.Is4() {
		v := addr.As4()
		copy(dst[12:], v[:])
	} else {
		v := addr.As16()
		copy(dst, v[:])
	}
}

func writeTrustDatagram(w io.Writer, packet trustDatagram) error {
	frame := make([]byte, 40+len(packet.payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(frame)-4))
	putTrustIP(frame[4:20], packet.source.Addr())
	binary.BigEndian.PutUint16(frame[20:22], packet.source.Port())
	putTrustIP(frame[22:38], packet.destination.Addr())
	binary.BigEndian.PutUint16(frame[38:40], packet.destination.Port())
	copy(frame[40:], packet.payload)
	_, err := w.Write(frame)
	return err
}

func (s *Server) serveTrustUDP(ctx context.Context, user string, w http.ResponseWriter, r *http.Request) {
	type flow struct {
		session *tuic.SocksUDPSession
		last    time.Time
	}
	flows := make(map[[2]netip.AddrPort]*flow)
	var mu sync.Mutex
	var writes sync.Mutex
	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cleanup := func() {
		mu.Lock()
		defer mu.Unlock()
		for _, f := range flows {
			_ = f.session.Close()
		}
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				cleanup()
				_ = r.Body.Close()
				return
			case now := <-ticker.C:
				mu.Lock()
				for key, f := range flows {
					if now.Sub(f.last) > 2*time.Minute {
						_ = f.session.Close()
						delete(flows, key)
					}
				}
				mu.Unlock()
			}
		}
	}()
	defer func() { cancel(); <-stopped; wg.Wait() }()
	w.WriteHeader(http.StatusOK)
	controller := http.NewResponseController(w)
	if controller.Flush() != nil {
		return
	}
	for {
		packet, err := readTrustDatagram(r.Body)
		if err != nil {
			return
		}
		if packet.destination.Port() == 0 {
			return
		}
		key := [2]netip.AddrPort{packet.source, packet.destination}
		mu.Lock()
		f := flows[key]
		full := len(flows) >= 128
		mu.Unlock()
		if f == nil {
			if full {
				return
			}
			session, err := s.relay.DialUDP(ctx, user)
			if err != nil {
				return
			}
			f = &flow{session: session, last: time.Now()}
			mu.Lock()
			flows[key] = f
			mu.Unlock()
			wg.Add(1)
			go func(f *flow, key [2]netip.AddrPort) {
				defer wg.Done()
				buffer := make([]byte, 65535)
				for {
					addr, payload, err := f.session.Receive(buffer)
					if err != nil {
						return
					}
					source, err := netip.ParseAddrPort(addr.String())
					if err != nil {
						return
					}
					mu.Lock()
					f.last = time.Now()
					mu.Unlock()
					writes.Lock()
					err = writeTrustDatagram(flushWriter{w, controller}, trustDatagram{source: source, destination: key[0], payload: payload})
					writes.Unlock()
					if err != nil {
						cancel()
						return
					}
				}
			}(f, key)
		}
		mu.Lock()
		f.last = time.Now()
		mu.Unlock()
		if _, err = f.session.Send(relayAddress(M.SocksaddrFromNetIP(packet.destination)), packet.payload); err != nil {
			return
		}
	}
}
