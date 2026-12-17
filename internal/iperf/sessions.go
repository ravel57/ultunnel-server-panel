package iperf

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"sync"
	"time"
)

// ErrSessionsBusy means every slot of the session pool is taken.
var ErrSessionsBusy = errors.New("all iperf3 test slots are in use")

const (
	// LoopbackBindHost is the dedicated loopback IP used for tunnel-only iperf3 sessions.
	// On Linux, all of 127.0.0.0/8 is natively routed to lo without creating a dummy device.
	LoopbackBindHost = "127.0.0.2"
	// A hard cap: a client that never connects, or never stops, is cut off here.
	sessionLifetime = 35 * time.Second
	// iperf3 binds within milliseconds; an exit this early means it could not start.
	sessionStartupGrace = 200 * time.Millisecond
)

// Session is a one-shot iperf3 server a single client may connect to.
type Session struct {
	Port      int
	ExpiresIn time.Duration
}

type sessionProc struct {
	cmd   *exec.Cmd
	done  chan struct{}
	timer *time.Timer
}

// Sessions starts throw-away `iperf3 -s -1` servers on demand, one per client,
// so that many clients can measure at once despite iperf3 serving one at a time.
type Sessions struct {
	mu     sync.Mutex
	lookup func() (string, error)
	ttl    time.Duration
	active map[int]*sessionProc
}

// NewSessions returns an empty pool that resolves iperf3 via LookupBinary.
func NewSessions() *Sessions {
	return &Sessions{lookup: LookupBinary, ttl: sessionLifetime, active: map[int]*sessionProc{}}
}

var (
	defaultSessions     *Sessions
	defaultSessionsOnce sync.Once
)

// GetSessions returns the process-wide pool used by the panel.
func GetSessions() *Sessions {
	defaultSessionsOnce.Do(func() { defaultSessions = NewSessions() })
	return defaultSessions
}

// Open starts a one-shot server on the first free port of base+1..base+maxSessions.
// The server exits after one client finishes, or when its lifetime runs out.
func (s *Sessions) Open(base, maxSessions int) (Session, error) {
	return s.OpenOn(base, maxSessions, "")
}

// OpenOn starts a one-shot server bound to bindHost (or all interfaces when empty)
// on the first free port of base+1..base+maxSessions.
func (s *Sessions) OpenOn(base, maxSessions int, bindHost string) (Session, error) {
	if base < 1 || maxSessions < 1 || base+maxSessions > 65535 {
		return Session{}, fmt.Errorf("invalid iperf3 session range: base %d, %d sessions", base, maxSessions)
	}
	bin, err := s.lookup()
	if err != nil {
		return Session{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for port := base + 1; port <= base+maxSessions; port++ {
		if _, taken := s.active[port]; taken || !portIsFree(bindHost, port) {
			continue
		}
		if err := s.startLocked(bin, bindHost, port); err != nil {
			return Session{}, err
		}
		return Session{Port: port, ExpiresIn: s.ttl}, nil
	}
	return Session{}, ErrSessionsBusy
}

func (s *Sessions) startLocked(bin, bindHost string, port int) error {
	args := []string{"-s", "-1"}
	if bindHost != "" {
		args = append(args, "-B", bindHost)
	}
	args = append(args, "-p", strconv.Itoa(port))
	cmd := exec.CommandContext(context.Background(), bin, args...)
	bindToParent(cmd)
	stderr := &tailBuffer{limit: 512}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start iperf3: %w", err)
	}
	proc := &sessionProc{cmd: cmd, done: make(chan struct{})}
	proc.timer = time.AfterFunc(s.ttl, func() { _ = cmd.Process.Kill() })
	s.active[port] = proc
	go func() {
		_ = cmd.Wait()
		close(proc.done)
		proc.timer.Stop()
		s.mu.Lock()
		if s.active[port] == proc {
			delete(s.active, port)
		}
		s.mu.Unlock()
	}()

	select {
	case <-proc.done:
		return fmt.Errorf("iperf3 exited at start-up: %s", stderr.String())
	case <-time.After(sessionStartupGrace):
		return nil
	}
}

// Active reports how many session servers are alive.
func (s *Sessions) Active() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.active)
}

// StopAll kills every session server, e.g. on panel shutdown.
func (s *Sessions) StopAll() {
	s.mu.Lock()
	procs := make([]*sessionProc, 0, len(s.active))
	for _, p := range s.active {
		procs = append(procs, p)
	}
	s.mu.Unlock()
	for _, p := range procs {
		_ = p.cmd.Process.Kill()
	}
	for _, p := range procs {
		select {
		case <-p.done:
		case <-time.After(2 * time.Second):
		}
	}
}

func portIsFree(bindHost string, port int) bool {
	addr := ":" + strconv.Itoa(port)
	if bindHost != "" {
		addr = net.JoinHostPort(bindHost, strconv.Itoa(port))
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	_ = l.Close()
	return true
}
