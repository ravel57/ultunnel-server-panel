package iperf

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
)

// iperf3 serves one client at a time and can stay "busy" after a client vanished;
// --idle-timeout restarts it. Older builds reject the option, so it is detected.
const idleTimeoutSeconds = "30"

// DefaultPort is iperf3's own default.
const DefaultPort = 5201

// Config is the desired state of the managed iperf3 server.
type Config struct {
	Enable bool
	Port   int
}

// State is what the panel reports about its own iperf3 server; Port is zero
// unless the process is actually alive, so a dead server is never advertised.
type State struct {
	Running bool
	Port    int
}

// Server supervises one `iperf3 -s` child process.
type Server struct {
	mu      sync.Mutex
	lookup  func() (string, error)
	cmd     *exec.Cmd
	done    chan struct{}
	port    int
	lastErr string
}

// NewServer returns a stopped server that resolves iperf3 via LookupBinary.
func NewServer() *Server {
	return &Server{lookup: LookupBinary}
}

var (
	defaultServer     *Server
	defaultServerOnce sync.Once
)

// GetServer returns the process-wide server used by the panel.
func GetServer() *Server {
	defaultServerOnce.Do(func() { defaultServer = NewServer() })
	return defaultServer
}

// Reconcile starts, restarts or stops the child so it matches cfg. It is cheap
// to call repeatedly: an unchanged, healthy server is left alone.
func (s *Server) Reconcile(cfg Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !cfg.Enable {
		s.stopLocked()
		s.lastErr = ""
		return nil
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		s.stopLocked()
		return fmt.Errorf("iperf3 port %d is out of range 1-65535", cfg.Port)
	}
	if s.aliveLocked() && s.port == cfg.Port {
		return nil
	}
	s.stopLocked()

	bin, err := s.lookup()
	if err != nil {
		return err
	}
	return s.startLocked(bin, cfg.Port)
}

func (s *Server) startLocked(bin string, port int) error {
	args := []string{"-s", "-p", strconv.Itoa(port)}
	if supportsIdleTimeout(bin) {
		args = append(args, "--idle-timeout", idleTimeoutSeconds)
	}
	cmd := exec.CommandContext(context.Background(), bin, args...)
	bindToParent(cmd)
	stderr := &tailBuffer{limit: 512}
	cmd.Stderr = stderr
	done := make(chan struct{})
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start iperf3: %w", err)
	}
	s.cmd, s.done, s.port = cmd, done, port
	go func() {
		err := cmd.Wait()
		close(done)
		if err != nil {
			s.noteExit(cmd, err, stderr.String())
		}
	}()
	return nil
}

// noteExit logs an unexpected exit once per distinct message, so a port that is
// taken does not fill the log on every reconcile tick.
func (s *Server) noteExit(cmd *exec.Cmd, err error, stderr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cmd != cmd {
		return
	}
	msg := strings.TrimSpace(stderr)
	if msg == "" {
		msg = err.Error()
	}
	if msg != s.lastErr {
		s.lastErr = msg
		logger.Warningf("iperf: server on port %d exited: %s", s.port, msg)
	}
}

// tailBuffer keeps the last limit bytes written, enough for iperf3's one-line errors.
type tailBuffer struct {
	mu    sync.Mutex
	limit int
	buf   []byte
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	if over := len(b.buf) - b.limit; over > 0 {
		b.buf = b.buf[over:]
	}
	return len(p), nil
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

func (s *Server) aliveLocked() bool {
	if s.done == nil {
		return false
	}
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

func (s *Server) stopLocked() {
	if s.cmd == nil {
		return
	}
	if s.aliveLocked() {
		_ = s.cmd.Process.Kill()
		select {
		case <-s.done:
		case <-time.After(2 * time.Second):
		}
	}
	s.cmd, s.done, s.port = nil, nil, 0
}

// Stop terminates the child; safe to call when it is not running.
func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked()
}

// State reports whether the child is alive and on which port.
func (s *Server) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.aliveLocked() {
		return State{}
	}
	return State{Running: true, Port: s.port}
}

func (s *Server) pid() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cmd == nil || s.cmd.Process == nil {
		return 0
	}
	return s.cmd.Process.Pid
}

func (s *Server) kill() {
	s.mu.Lock()
	cmd := s.cmd
	s.mu.Unlock()
	if cmd != nil {
		_ = cmd.Process.Kill()
	}
}

// supportsIdleTimeout reads the binary's own --help: version numbers say little
// about distro builds, and an unknown option makes iperf3 exit at start-up.
func supportsIdleTimeout(bin string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, bin, "--help").CombinedOutput()
	return strings.Contains(string(out), "--idle-timeout")
}
