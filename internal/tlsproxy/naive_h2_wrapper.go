package tlsproxy

import (
	"net"
	"sync"

	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

// naiveH2ConnWrapper is the local equivalent of sing-box's HTTP2ConnWrapper.
// Keep the padding codec, ResponseWriter.Write and Flush under the same lock.
// Do not expose Upstream/WriterReplaceable: copy optimizations must not bypass it.
type naiveH2ConnWrapper struct {
	N.ExtendedConn
	access    sync.Mutex
	closed    bool
	closeOnce sync.Once
	closeErr  error
}

func (w *naiveH2ConnWrapper) Write(p []byte) (int, error) {
	w.access.Lock()
	defer w.access.Unlock()
	if w.closed {
		return 0, net.ErrClosed
	}
	return w.ExtendedConn.Write(p)
}

func (w *naiveH2ConnWrapper) WriteBuffer(buffer *buf.Buffer) error {
	w.access.Lock()
	defer w.access.Unlock()
	if w.closed {
		buffer.Release()
		return net.ErrClosed
	}
	return w.ExtendedConn.WriteBuffer(buffer)
}

// CloseWrapper waits for the current write/flush and rejects all future writes.
// It must run before the HTTP handler returns, even on early routing failures.
func (w *naiveH2ConnWrapper) CloseWrapper() {
	w.access.Lock()
	defer w.access.Unlock()
	w.closed = true
}

func (w *naiveH2ConnWrapper) Close() error {
	w.CloseWrapper()
	w.closeOnce.Do(func() { w.closeErr = w.ExtendedConn.Close() })
	return w.closeErr
}
