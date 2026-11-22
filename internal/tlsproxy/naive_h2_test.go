package tlsproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"golang.org/x/net/http2"
)

func TestNaiveHTTP2Trace(t *testing.T) {
	t.Setenv("UL_UI_NAIVE_TRACE", "1")
	before := naiveTraceSequence.Load()
	if !t.Run("reuse", TestNaiveHTTP2Reuse) {
		return
	}
	events := make(map[string]map[string]bool)
	for _, line := range logger.GetLogs(10000, "info") {
		pos := strings.Index(line, "naive_trace id=")
		if pos < 0 {
			continue
		}
		var id, stage string
		for _, field := range strings.Fields(line[pos:]) {
			if strings.HasPrefix(field, "id=") {
				id = strings.TrimPrefix(field, "id=")
			}
			if strings.HasPrefix(field, "stage=") {
				stage = strings.TrimPrefix(field, "stage=")
			}
		}
		sequence, _ := strconv.ParseUint(id[strings.LastIndex(id, "-")+1:], 10, 64)
		if sequence <= before {
			continue
		}
		if strings.Contains(line, "secret") || strings.Contains(line, "alice") || strings.Contains(line, "Proxy-Authorization") {
			t.Fatal("diagnostics exposed authentication data")
		}
		if events[id] == nil {
			events[id] = make(map[string]bool)
		}
		events[id][stage] = true
		if stage == "h2.state.new" && !strings.Contains(line, "read_padding=0 write_padding=0") {
			t.Fatal("CONNECT reused padding state")
		}
	}
	if len(events) != 25 {
		t.Fatalf("traced %d CONNECTs, want 25", len(events))
	}
	dataStreams := 0
	for id, stages := range events {
		for _, stage := range []string{"connect.begin", "response.flush", "h2.state.new", "dial.begin", "dial.end", "new_connection.return", "connect.end"} {
			if !stages[stage] {
				t.Errorf("request %s missing %s", id, stage)
			}
		}
		if stages["payload.read.first"] {
			dataStreams++
			for _, stage := range []string{"body.read.begin", "body.read.first", "payload.write.begin", "payload.flush", "copy.upload.end", "copy.download.end"} {
				if !stages[stage] {
					t.Errorf("request %s missing %s", id, stage)
				}
			}
		}
	}
	if dataStreams != 23 {
		t.Fatalf("traced %d data streams, want 23", dataStreams)
	}
}

func TestNaiveHTTP2Reuse(t *testing.T) {
	inst, config, target := serverFixture(t)
	inst.Protocol = "naive"
	server := NewServer(inst, &testRelay{users: make(chan string, 128)})
	defer server.Close()
	completed := make(chan struct{}, 128)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		server.serveNaive(w, r)
		completed <- struct{}{}
	}))
	var err error
	ts.TLS, err = inst.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	config.NextProtos = []string{"h2"}
	raw, err := tls.Dial("tcp", ts.Listener.Addr().String(), config)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if raw.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatal("HTTP/2 was not negotiated")
	}
	// A ClientConn cannot redial: all streams below must use this one TLS connection.
	cc, err := new(http2.Transport).NewClientConn(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	endpoint, _ := url.Parse(ts.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	exchange := func(id int) error {
		streamCtx, stop := context.WithCancel(ctx)
		defer stop()
		reader, writer := io.Pipe()
		defer reader.Close()
		defer writer.Close()
		req := (&http.Request{Method: http.MethodConnect, URL: endpoint, Host: target, Header: make(http.Header), Body: reader}).WithContext(streamCtx)
		req.Header.Set("Padding", "test")
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:secret")))
		res, err := cc.RoundTrip(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode != 200 || res.ProtoMajor != 2 || res.Header.Get("Padding") == "" {
			return fmt.Errorf("bad CONNECT: %s, %s", res.Status, res.Proto)
		}
		var encoder, decoder paddingConn
		// Cross the eight padded frames boundary, then exercise chunking and flow control.
		for frame := range 12 {
			size := 97 + frame
			if frame == 11 {
				size = 160 << 10
			}
			payload := bytes.Repeat([]byte{byte(id), byte(frame), 0xff}, size)
			sent := make(chan error, 1)
			go func() { _, err := encoder.writeChunked(writer, payload); sent <- err }()
			got := make([]byte, len(payload))
			_, err := io.ReadFull(naivePaddingReader{&decoder, res.Body}, got)
			if err != nil {
				return err
			}
			if err := <-sent; err != nil {
				return err
			}
			if !bytes.Equal(got, payload) {
				return fmt.Errorf("stream %d frame %d corrupted", id, frame)
			}
		}
		// Send END_STREAM, drain final padding, and require a clean response END_STREAM.
		if err := writer.Close(); err != nil {
			return err
		}
		rest, err := io.ReadAll(naivePaddingReader{&decoder, res.Body})
		if err != nil || len(rest) != 0 {
			return fmt.Errorf("stream termination: bytes=%d err=%v", len(rest), err)
		}
		return nil
	}
	for i := range 10 {
		if err := exchange(i); err != nil {
			t.Fatalf("sequential %d: %v", i+1, err)
		}
	}
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			if err := exchange(i + 10); err != nil {
				t.Errorf("parallel %d: %v", i, err)
			}
		})
	}
	wg.Wait()
	for range 22 {
		select {
		case <-completed:
		case <-ctx.Done():
			t.Fatal("CONNECT handler did not finish")
		}
	}
	// Cancel an idle stream and verify the handler exits and the connection survives.
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	streamCtx, stop := context.WithCancel(ctx)
	req := (&http.Request{Method: http.MethodConnect, URL: endpoint, Host: target, Header: make(http.Header), Body: reader}).WithContext(streamCtx)
	req.Header.Set("Padding", "test")
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:secret")))
	res, err := cc.RoundTrip(req)
	if err != nil {
		stop()
		t.Fatal(err)
	}
	stop()
	res.Body.Close()
	select {
	case <-completed:
	case <-ctx.Done():
		t.Fatal("canceled handler did not finish")
	}
	if err := exchange(99); err != nil {
		t.Fatalf("reuse after cancellation: %v", err)
	}
	// Server cancellation must also terminate an open CONNECT without closing its TLS peer first.
	reader2, writer2 := io.Pipe()
	defer reader2.Close()
	defer writer2.Close()
	req = req.Clone(ctx)
	req.Body = reader2
	res, err = cc.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	server.cancel()
	_, err = io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case <-completed:
		case <-ctx.Done():
			t.Fatal("server cancellation did not finish handler")
		}
	}
}

type naivePaddingReader struct {
	codec  *paddingConn
	reader io.Reader
}

func (r naivePaddingReader) Read(p []byte) (int, error) { return r.codec.readWithPadding(r.reader, p) }

func TestNaiveHTTP2WrapperWritesAndClose(t *testing.T) {
	var wire bytes.Buffer
	reader := &naiveCloseCounter{Reader: bytes.NewReader(nil)}
	conn := &naiveH2Conn{reader: reader, writer: &wire, flusher: http.NewResponseController(httptest.NewRecorder())}
	wrapper := &naiveH2ConnWrapper{ExtendedConn: bufio.NewExtendedConn(conn)}
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			var err error
			if i%2 == 0 {
				_, err = wrapper.Write([]byte{byte(i)})
			} else {
				buffer := buf.NewSize(259)
				buffer.Resize(3, 0)
				buffer.WriteByte(byte(i))
				err = wrapper.WriteBuffer(buffer)
			}
			if err != nil {
				t.Errorf("write: %v", err)
			}
		})
	}
	wg.Wait()
	wrapper.CloseWrapper()
	var codec paddingConn
	got, err := io.ReadAll(naivePaddingReader{&codec, &wire})
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[byte]bool)
	for _, b := range got {
		seen[b] = true
	}
	if len(got) != 32 || len(seen) != 32 {
		t.Fatalf("corrupted concurrent frames: %v", got)
	}
	for range 16 {
		wg.Go(func() {
			if _, err := wrapper.Write([]byte("late")); !errors.Is(err, net.ErrClosed) {
				t.Errorf("late write: %v", err)
			}
			buffer := buf.New()
			if err := wrapper.WriteBuffer(buffer); !errors.Is(err, net.ErrClosed) {
				t.Errorf("late buffer write: %v", err)
			}
			if err := wrapper.Close(); err != nil {
				t.Errorf("close: %v", err)
			}
		})
	}
	wg.Wait()
	if reader.closes.Load() != 1 {
		t.Fatalf("body closed %d times", reader.closes.Load())
	}
	if wire.Len() != 0 {
		t.Fatal("write after CloseWrapper reached ResponseWriter")
	}
}

// CloseWrapper must drain an in-flight Flush before net/http can reuse the writer.
func TestNaiveHTTP2WrapperCloseDuringFlush(t *testing.T) {
	writer := &blockingNaiveResponseWriter{ResponseRecorder: httptest.NewRecorder(), entered: make(chan struct{}), release: make(chan struct{})}
	conn := &naiveH2Conn{reader: bytes.NewReader(nil), writer: writer, flusher: http.NewResponseController(writer)}
	wrapper := &naiveH2ConnWrapper{ExtendedConn: bufio.NewExtendedConn(conn)}
	written := make(chan error, 1)
	go func() { _, err := wrapper.Write([]byte("in flight")); written <- err }()
	<-writer.entered
	closed := make(chan struct{})
	go func() { wrapper.CloseWrapper(); close(closed) }()
	select {
	case <-closed:
		t.Error("CloseWrapper returned before Flush completed")
	default:
	}
	close(writer.release)
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	<-closed
	if _, err := wrapper.Write([]byte("late")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("late write: %v", err)
	}
}

type blockingNaiveResponseWriter struct {
	*httptest.ResponseRecorder
	entered, release chan struct{}
}

func (w *blockingNaiveResponseWriter) Flush() {
	close(w.entered)
	<-w.release
	w.ResponseRecorder.Flush()
}

func TestNaiveHTTP2FlushError(t *testing.T) {
	for _, buffered := range []bool{false, true} {
		t.Run(fmt.Sprintf("buffered=%v", buffered), func(t *testing.T) {
			want := errors.New("flush failed")
			writer := naiveFlushErrorWriter{ResponseRecorder: httptest.NewRecorder(), err: want}
			conn := &naiveH2Conn{reader: bytes.NewReader(nil), writer: writer, flusher: http.NewResponseController(writer)}
			var err error
			if buffered {
				buffer := buf.NewSize(259)
				buffer.Resize(3, 0)
				buffer.WriteByte(1)
				err = conn.WriteBuffer(buffer)
			} else {
				_, err = conn.Write([]byte{1})
			}
			if !errors.Is(err, want) {
				t.Fatalf("flush error=%v want %v", err, want)
			}
		})
	}
}

type naiveFlushErrorWriter struct {
	*httptest.ResponseRecorder
	err error
}

func (w naiveFlushErrorWriter) FlushError() error { return w.err }

// Closing concurrently from the relay and request cancellation must be idempotent.
type naiveCloseCounter struct {
	io.Reader
	closes atomic.Int32
}

func (r *naiveCloseCounter) Close() error { r.closes.Add(1); return nil }
