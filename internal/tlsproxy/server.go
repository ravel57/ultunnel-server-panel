package tlsproxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	anytls "github.com/anytls/sing-anytls"
	"github.com/anytls/sing-anytls/padding"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	shadowtls "github.com/sagernet/sing-shadowtls"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"

	"github.com/mhsanaei/3x-ui/v3/internal/deviceguard"
	xlogger "github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/tuic"
)

type Relay interface {
	DialTCP(context.Context, string, *tuic.Address) (net.Conn, error)
	DialUDP(context.Context, string) (*tuic.SocksUDPSession, error)
}

type deviceSessionState struct {
	activeBucket string
	handles      map[uint64]func()
	switches     deviceguard.SwitchTracker
}

type Server struct {
	running        atomic.Bool
	ipUsers        map[string]map[string]int
	deviceSessions map[string]*deviceSessionState
	nextSessionID  uint64

	inst        Instance
	relay       Relay
	ctx         context.Context
	cancel      context.CancelFunc
	listener    net.Listener
	mu          sync.Mutex
	connections map[net.Conn]struct{}
	closed      bool
	wg          sync.WaitGroup
	closeHTTP   func() error
}

func NewServer(inst Instance, relay Relay) *Server {
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{inst: inst, relay: relay, ctx: ctx, cancel: cancel, connections: make(map[net.Conn]struct{})}
}

//nolint:staticcheck // sing-shadowsocks exposes the legacy metadata interface.
func (s *Server) Running() bool { return s.running.Load() }

func (s *Server) Start() error {
	if s.inst.Protocol == "trusttunnel" || s.inst.Protocol == "naive" {
		return s.startTrustTunnel()
	}
	var serve func(net.Conn)
	handler := &streamHandler{server: s}
	if s.inst.Protocol == "anytls" {
		config, err := s.inst.TLSConfig()
		if err != nil {
			return err
		}
		users := make([]anytls.User, 0, len(s.inst.Clients))
		for _, c := range s.inst.Clients {
			users = append(users, anytls.User{Name: c.Email, Password: c.Password})
		}
		service, err := anytls.NewService(anytls.ServiceConfig{Users: users, PaddingScheme: padding.DefaultPaddingScheme, Handler: handler, Logger: logger.NOP()})
		if err != nil {
			return err
		}
		serve = func(conn net.Conn) {
			secure := tls.Server(conn, config)
			ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
			err := secure.HandshakeContext(ctx)
			cancel()
			if err != nil {
				return
			}
			_ = secure.SetReadDeadline(time.Now().Add(10 * time.Second))
			_ = service.NewConnection(s.ctx, &firstReadConn{Conn: secure}, M.SocksaddrFromNet(conn.RemoteAddr()), nil)
		}
	} else {
		inner, err := shadowaead.NewService("chacha20-ietf-poly1305", nil, s.inst.ShadowsocksPassword, 120, handler)
		if err != nil {
			return err
		}
		users := make([]shadowtls.User, 0, len(s.inst.Clients))
		for _, c := range s.inst.Clients {
			users = append(users, shadowtls.User{Name: c.Email, Password: c.Password})
		}
		service, err := shadowtls.NewService(shadowtls.ServiceConfig{Version: 3, Users: users, StrictMode: true, Handshake: shadowtls.HandshakeConfig{Server: M.ParseSocksaddr(s.inst.HandshakeServer), Dialer: &N.DefaultDialer{Dialer: net.Dialer{Timeout: 10 * time.Second}}}, Handler: connectionHandler(func(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
			_ = conn.SetDeadline(time.Time{})
			err := inner.NewConnection(ctx, conn, M.Metadata{Source: source, Destination: destination})
			if err != nil {
				_ = conn.Close()
			}
			if onClose != nil {
				onClose(err)
			}
		}), Logger: logger.NOP()})
		if err != nil {
			return err
		}
		serve = func(conn net.Conn) {
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			_ = service.NewConnection(s.ctx, conn, M.SocksaddrFromNet(conn.RemoteAddr()), M.Socksaddr{}, nil)
		}
	}
	listener, err := (&net.ListenConfig{}).Listen(s.ctx, "tcp", s.inst.Address())
	if err != nil {
		return err
	}
	s.listener = listener
	s.running.Store(true)
	s.wg.Add(1)
	go func() {
		defer s.running.Store(false)
		defer s.wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if !s.track(conn) {
				_ = conn.Close()
				continue
			}
			s.wg.Add(1)
			go func() { defer s.wg.Done(); defer s.untrack(conn); defer conn.Close(); serve(conn) }()
		}
	}()
	return nil
}

func (s *Server) track(conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || len(s.connections) >= 4096 {
		return false
	}
	s.connections[conn] = struct{}{}
	return true
}
func (s *Server) untrack(conn net.Conn) { s.mu.Lock(); delete(s.connections, conn); s.mu.Unlock() }
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	s.cancel()
	for conn := range s.connections {
		_ = conn.Close()
	}
	s.mu.Unlock()
	if s.listener != nil {
		_ = s.listener.Close()
	}
	if s.closeHTTP != nil {
		_ = s.closeHTTP()
	}
	s.wg.Wait()
	return nil
}

type firstReadConn struct {
	net.Conn
	once sync.Once
}

func (c *firstReadConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.once.Do(func() { _ = c.SetReadDeadline(time.Time{}) })
	}
	return n, err
}

type connectionHandler func(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc)

func (h connectionHandler) NewConnectionEx(ctx context.Context, c net.Conn, src, dst M.Socksaddr, close N.CloseHandlerFunc) {
	h(ctx, c, src, dst, close)
}

type streamHandler struct{ server *Server }

//nolint:staticcheck // Adapt the AnyTLS handler to sing-shadowsocks metadata.
func (h *streamHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	go func() {
		err := h.NewConnection(ctx, conn, M.Metadata{Source: source, Destination: destination})
		_ = conn.Close()
		if onClose != nil {
			onClose(err)
		}
	}()
}

//nolint:staticcheck // Required by the sing-shadowsocks service interface.
func (h *streamHandler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	trace := traceNaiveContext(ctx)
	trace.event("new_connection.begin", "destination=%q", metadata.Destination.String())
	defer conn.Close()
	user, ok := auth.UserFromContext[string](ctx)
	if !ok || user == "" {
		return fmt.Errorf("missing authenticated user")
	}
	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()
	release, err := h.server.acquireSession(user, metadata.Source.Addr.Unmap().String(), func() {
		streamCancel()
		_ = conn.Close()
	})
	if err != nil {
		trace.event("admission.error", "error=%v", err)
		return err
	}
	defer release()

	if metadata.Destination.Fqdn == uot.MagicAddress || metadata.Destination.Fqdn == uot.LegacyMagicAddress {
		var request uot.Request
		if metadata.Destination.Fqdn == uot.MagicAddress {
			r, err := uot.ReadRequest(conn)
			if err != nil {
				return err
			}
			request = *r
		}
		packet := uot.NewConn(conn, request)
		udp, err := h.server.relay.DialUDP(streamCtx, user)
		if err != nil {
			return err
		}
		defer udp.Close()
		stopUDP := context.AfterFunc(streamCtx, func() { _ = udp.Close(); _ = conn.Close() })
		defer stopUDP()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer conn.Close()
			buffer := make([]byte, 65535)
			for {
				addr, payload, err := udp.Receive(buffer)
				if err != nil {
					return
				}
				if _, err = packet.WriteTo(payload, M.ParseSocksaddr(addr.String()).UDPAddr()); err != nil {
					return
				}
			}
		}()
		buffer := make([]byte, 65535)
		for {
			n, addr, err := packet.ReadFrom(buffer)
			if err != nil {
				break
			}
			if _, err = udp.Send(relayAddress(M.SocksaddrFromNet(addr)), buffer[:n]); err != nil {
				break
			}
		}
		_ = udp.Close()
		_ = conn.Close()
		<-done
		return nil
	}
	trace.event("dial.begin", "destination=%q relay_type=%T", metadata.Destination.String(), h.server.relay)
	upstream, err := h.server.relay.DialTCP(streamCtx, user, relayAddress(metadata.Destination))
	if err != nil {
		trace.event("dial.end", "error=%v", err)
		return err
	}
	trace.event("dial.end", "error=<nil> local=%q peer=%q", upstream.LocalAddr(), upstream.RemoteAddr())
	defer upstream.Close()
	stopStream := context.AfterFunc(streamCtx, func() { _ = conn.Close(); _ = upstream.Close() })
	defer stopStream()
	stop := context.AfterFunc(h.server.ctx, func() { _ = conn.Close(); _ = upstream.Close() })
	defer stop()
	if trace != nil {
		copyDuplexNaiveTrace(conn, upstream, trace)
	} else {
		copyDuplex(conn, upstream)
	}
	return nil
}

//nolint:staticcheck // Required by the sing-shadowsocks service interface.
func (h *streamHandler) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata M.Metadata) error {
	return fmt.Errorf("native UDP is unavailable; use UDP over TCP")
}
func (h *streamHandler) NewError(ctx context.Context, err error) {}

func relayAddress(addr M.Socksaddr) *tuic.Address {
	out := &tuic.Address{Type: tuic.AddrTypeDomain, Host: addr.Fqdn, Port: addr.Port}
	if addr.Addr.IsValid() {
		out.IP = net.IP(addr.Addr.AsSlice())
		if addr.Addr.Is4() {
			out.Type = tuic.AddrTypeIPv4
		} else {
			out.Type = tuic.AddrTypeIPv6
		}
	}
	return out
}

func copyDuplex(a, b net.Conn) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(b, a)
		if closer, ok := b.(interface{ CloseWrite() error }); ok {
			_ = closer.CloseWrite()
		} else {
			_ = b.Close()
		}
	}()
	_, _ = io.Copy(a, b)
	_ = a.Close()
	_ = b.Close()
	<-done
}

func (s *Server) acquireIP(user, ip string) (func(), error) {
	return s.acquireSession(user, ip, nil)
}

func (s *Server) acquireSession(user, ip string, evict func()) (func(), error) {
	limit := 0
	for _, client := range s.inst.Clients {
		if client.Email == user {
			limit = client.LimitIP
			break
		}
	}
	if limit == 0 {
		if !deviceguard.IsDeviceClient(user) || !deviceguard.Enabled() {
			return func() {}, nil
		}
		return s.acquireDeviceSession(user, ip, evict)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, fmt.Errorf("server closed")
	}
	if s.ipUsers == nil {
		s.ipUsers = make(map[string]map[string]int)
	}
	ips := s.ipUsers[user]
	if ips == nil {
		ips = make(map[string]int)
		s.ipUsers[user] = ips
	}
	if ips[ip] == 0 && len(ips) >= limit {
		return nil, fmt.Errorf("client concurrent IP limit reached")
	}
	ips[ip]++
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			ips[ip]--
			if ips[ip] == 0 {
				delete(ips, ip)
			}
			if len(ips) == 0 {
				delete(s.ipUsers, user)
			}
		})
	}, nil
}

// acquireDeviceSession enforces last-writer-wins single-network ownership for ultd-*
// device credentials without rejecting or banning the incoming client. Honest roaming
// (Wi-Fi <-> 4G) seamlessly replaces stale streams from the previous network, while
// two concurrent users on different networks continuously evict each other's streams.
func (s *Server) acquireDeviceSession(user, ip string, evict func()) (func(), error) {
	bucket := deviceguard.NetworkBucket(ip)
	if bucket == "" {
		return func() {}, nil
	}

	now := time.Now()
	var (
		toEvict    []func()
		warn       bool
		warnCount  int
		prevBucket string
		sessionID  uint64
	)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, fmt.Errorf("server closed")
	}
	if s.deviceSessions == nil {
		s.deviceSessions = make(map[string]*deviceSessionState)
	}
	st := s.deviceSessions[user]
	if st == nil {
		st = &deviceSessionState{handles: make(map[uint64]func())}
		s.deviceSessions[user] = st
	}
	if st.activeBucket != "" && st.activeBucket != bucket && len(st.handles) > 0 {
		prevBucket = st.activeBucket
		toEvict = make([]func(), 0, len(st.handles))
		for _, fn := range st.handles {
			if fn != nil {
				toEvict = append(toEvict, fn)
			}
		}
		st.handles = make(map[uint64]func())
		warn, warnCount = st.switches.Record(now)
	}
	st.activeBucket = bucket
	s.nextSessionID++
	sessionID = s.nextSessionID
	st.handles[sessionID] = evict
	s.mu.Unlock()

	if warn {
		xlogger.Warningf("[DeviceGuard] tlsproxy(%s): rapid network switching detected for %s (%s -> %s, %d switches/60s)",
			s.inst.Protocol, user, prevBucket, bucket, warnCount)
	}
	for _, fn := range toEvict {
		fn()
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			cur := s.deviceSessions[user]
			if cur == nil {
				return
			}
			delete(cur.handles, sessionID)
			if len(cur.handles) == 0 {
				cur.activeBucket = ""
				if cur.switches.Stale(time.Now()) {
					delete(s.deviceSessions, user)
				}
			}
		})
	}, nil
}
