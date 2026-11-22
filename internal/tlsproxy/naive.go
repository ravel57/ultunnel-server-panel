package tlsproxy

import (
	"bufio"
	"context"
	"net"
	"net/http"

	"github.com/mhsanaei/3x-ui/v3/internal/tuic"
	"github.com/sagernet/sing/common/auth"
	singbufio "github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
)

// Naive uses padding inside the authenticated CONNECT stream, including UoT streams.
//
//nolint:staticcheck // streamHandler implements the legacy sing-shadowsocks interface.
func (s *Server) serveNaive(w http.ResponseWriter, r *http.Request) {
	destination := r.Header.Get("-connect-authority")
	if destination == "" {
		destination = r.Host
	}
	trace := newNaiveTrace(s, r, destination)
	if trace != nil {
		defer trace.finish(r.Context())
		r = r.WithContext(context.WithValue(r.Context(), naiveTraceKey{}, trace))
		r.Body = &naiveTraceBody{ReadCloser: r.Body, trace: trace}
		r = r.WithContext(tuic.WithRelayTrace(r.Context(), func(stage, endpoint string, err error) {
			trace.event("relay."+stage, "endpoint=%q error=%v", endpoint, err)
		}))
		stopTrace := context.AfterFunc(r.Context(), func() { trace.event("request.context.done", "error=%v", r.Context().Err()) })
		defer stopTrace()
	}
	if r.Method != http.MethodConnect || r.Header.Get("Padding") == "" {
		trace.event("connect.reject", "status=404")
		http.NotFound(w, r)
		return
	}
	user, ok := s.trustUser(r)
	if !ok {
		trace.event("connect.reject", "status=407")
		w.Header().Set("Proxy-Authenticate", `Basic realm="proxy"`)
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	target := M.ParseSocksaddr(destination).Unwrap()
	if !target.IsValid() || (target.Port == 0 && target.Fqdn != uot.MagicAddress && target.Fqdn != uot.LegacyMagicAddress) {
		w.WriteHeader(http.StatusBadRequest)
		trace.event("connect.reject", "status=400")
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(s.ctx, func() { trace.event("server.context.done", "error=%v", s.ctx.Err()); cancel() })
	defer stop()
	ctx = auth.ContextWithUser(ctx, user)
	source := M.ParseSocksaddr(r.RemoteAddr)
	w.Header().Set("Padding", generatePaddingHeader())
	w.WriteHeader(http.StatusOK)
	trace.event("response.header", "status=200")
	if err := http.NewResponseController(w).Flush(); err != nil {
		trace.event("response.flush", "error=%v", err)
		return
	}
	trace.event("response.flush", "error=<nil>")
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
		// Like sing-box's v2rayhttp.NewHTTP2Wrapper, serialize writes and
		// prevent ResponseWriter access after this HTTP handler returns.
		h2conn := &naiveH2Conn{
			reader: r.Body, writer: w, flusher: http.NewResponseController(w), remoteAddress: source, trace: trace,
		}
		wrapper := &naiveH2ConnWrapper{ExtendedConn: singbufio.NewExtendedConn(h2conn)}
		trace.event("h2.state.new", "wrapper=%p codec=%p read_padding=%d write_padding=%d", wrapper, h2conn, h2conn.readPadding, h2conn.writePadding)
		defer wrapper.CloseWrapper()
		conn = wrapper
	}
	defer conn.Close()
	stopConn := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopConn()
	err := (&streamHandler{server: s}).NewConnection(ctx, conn, M.Metadata{Source: source, Destination: target})
	if trace != nil {
		trace.event("new_connection.return", "error=%v context_error=%v upload_bytes=%d upload_error=%v download_bytes=%d download_error=%v", err, ctx.Err(), trace.uploadBytes, trace.uploadError, trace.downloadBytes, trace.downloadError)
	}
}

type naiveBufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *naiveBufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
