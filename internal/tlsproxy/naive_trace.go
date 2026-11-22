package tlsproxy

// Temporary, opt-in CONNECT diagnostics. Never log headers, credentials or payloads.
import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
)

type naiveTraceKey struct{}

var naiveTraceSequence atomic.Uint64

type naiveTrace struct {
	id            string
	start         time.Time
	bodyBytes     atomic.Int64
	readBytes     atomic.Int64
	writeBytes    atomic.Int64
	firstBodyRead atomic.Bool
	firstWrite    atomic.Bool
	uploadBytes   int64
	downloadBytes int64
	uploadError   error
	downloadError error
}

func newNaiveTrace(s *Server, r *http.Request, destination string) *naiveTrace {
	if os.Getenv("UL_UI_NAIVE_TRACE") != "1" {
		return nil
	}
	d := &naiveTrace{id: time.Now().UTC().Format("20060102T150405.000000000") + "-" + strconv.FormatUint(naiveTraceSequence.Add(1), 10), start: time.Now()}
	d.event("connect.begin", "inbound=%d proto=%q source=%q local=%q destination=%q content_length=%d", s.inst.ID, r.Proto, r.RemoteAddr, r.Context().Value(http.LocalAddrContextKey), destination, r.ContentLength)
	return d
}

func traceNaiveContext(ctx context.Context) *naiveTrace {
	d, _ := ctx.Value(naiveTraceKey{}).(*naiveTrace)
	return d
}

func (d *naiveTrace) event(stage, format string, args ...any) {
	if d == nil {
		return
	}
	logger.Infof("naive_trace id=%s elapsed=%s stage=%s %s", d.id, time.Since(d.start).Round(time.Microsecond), stage, fmt.Sprintf(format, args...))
}

func (d *naiveTrace) finish(ctx context.Context) {
	if d == nil {
		return
	}
	d.event("connect.end", "body_wire_bytes=%d payload_read=%d payload_written=%d context_error=%v", d.bodyBytes.Load(), d.readBytes.Load(), d.writeBytes.Load(), ctx.Err())
}

type naiveTraceBody struct {
	io.ReadCloser
	trace *naiveTrace
}

func (r *naiveTraceBody) Read(p []byte) (int, error) {
	d := r.trace
	if d.firstBodyRead.CompareAndSwap(false, true) {
		d.event("body.read.begin", "")
	}
	n, err := r.ReadCloser.Read(p)
	if n > 0 && d.bodyBytes.Add(int64(n)) == int64(n) {
		d.event("body.read.first", "bytes=%d", n)
	}
	if err != nil {
		d.event("body.read.end", "bytes=%d error=%v", d.bodyBytes.Load(), err)
	}
	return n, err
}

func (r *naiveTraceBody) Close() error {
	err := r.ReadCloser.Close()
	r.trace.event("body.close", "error=%v", err)
	return err
}

// Match copyDuplex's ordering and half-close behavior exactly; diagnostics only.
func copyDuplexNaiveTrace(a, b net.Conn, d *naiveTrace) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		n, err := io.Copy(b, a)
		d.uploadBytes, d.uploadError = n, err
		d.event("copy.upload.end", "bytes=%d error=%v", n, err)
		if closer, ok := b.(interface{ CloseWrite() error }); ok {
			d.event("relay.close_write", "error=%v", closer.CloseWrite())
		} else {
			d.event("relay.close", "error=%v", b.Close())
		}
	}()
	n, err := io.Copy(a, b)
	d.downloadBytes, d.downloadError = n, err
	d.event("copy.download.end", "bytes=%d error=%v", n, err)
	d.event("client.close", "error=%v", a.Close())
	d.event("relay.close", "error=%v", b.Close())
	<-done
}
