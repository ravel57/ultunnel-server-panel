package tlsproxy

import (
	"bufio"
	"context"
	"net"
	"net/http"

	"github.com/sagernet/sing/common/auth"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
)

// Naive uses padding inside the authenticated CONNECT stream, including UoT streams.
//
//nolint:staticcheck // streamHandler implements the legacy sing-shadowsocks interface.
func (s *Server) serveNaive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect || r.Header.Get("Padding") == "" {
		http.NotFound(w, r)
		return
	}
	user, ok := s.trustUser(r)
	if !ok {
		w.Header().Set("Proxy-Authenticate", `Basic realm="proxy"`)
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	destination := r.Header.Get("-connect-authority")
	if destination == "" {
		destination = r.Host
	}
	target := M.ParseSocksaddr(destination).Unwrap()
	if !target.IsValid() || (target.Port == 0 && target.Fqdn != uot.MagicAddress && target.Fqdn != uot.LegacyMagicAddress) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	ctx = auth.ContextWithUser(ctx, user)
	source := M.ParseSocksaddr(r.RemoteAddr)
	w.Header().Set("Padding", generatePaddingHeader())
	w.WriteHeader(http.StatusOK)
	if err := http.NewResponseController(w).Flush(); err != nil {
		return
	}
	var conn net.Conn
	if hijacker, ok := w.(http.Hijacker); ok {
		raw, buffer, err := hijacker.Hijack()
		if err != nil {
			return
		}
		if !s.track(raw) {
			_ = raw.Close()
			return
		}
		defer s.untrack(raw)
		// Retain tunnel bytes already buffered while reading the HTTP request.
		conn = &naiveConn{Conn: &naiveBufferedConn{Conn: raw, reader: buffer.Reader}}
	} else {
		conn = &naiveH2Conn{reader: r.Body, writer: w, flusher: w.(http.Flusher), remoteAddress: source}
	}
	defer conn.Close()
	stopConn := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopConn()
	_ = (&streamHandler{server: s}).NewConnection(ctx, conn, M.Metadata{Source: source, Destination: target})
}

type naiveBufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *naiveBufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
