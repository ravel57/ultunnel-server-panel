package iperf

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"
)

// freeRange returns a base such that base+1..base+n are all free right now.
func freeRange(t *testing.T, n int) int {
	t.Helper()
	for attempt := 0; attempt < 50; attempt++ {
		base := freePort(t)
		if base+n > 65535 {
			continue
		}
		var held []net.Listener
		ok := true
		for p := base; p <= base+n; p++ {
			l, err := net.Listen("tcp", ":"+strconv.Itoa(p))
			if err != nil {
				ok = false
				break
			}
			held = append(held, l)
		}
		for _, l := range held {
			_ = l.Close()
		}
		if ok {
			return base
		}
	}
	t.Fatal("no free port range")
	return 0
}

func newTestSessions(t *testing.T, ttl time.Duration) *Sessions {
	t.Helper()
	s := NewSessions()
	s.ttl = ttl
	t.Cleanup(s.StopAll)
	return s
}

func TestSessionsServeOneClientEachConcurrently(t *testing.T) {
	requireIperf3(t)
	const clients = 3
	base := freeRange(t, clients)
	s := newTestSessions(t, time.Minute)
	bin, err := LookupBinary()
	if err != nil {
		t.Fatal(err)
	}

	opened := make([]Session, clients)
	seen := map[int]bool{}
	for i := range opened {
		if opened[i], err = s.Open(base, clients); err != nil {
			t.Fatal(err)
		}
		p := opened[i].Port
		if p <= base || p > base+clients || seen[p] {
			t.Fatalf("session %d got port %d, want a distinct port in %d..%d", i, p, base+1, base+clients)
		}
		seen[p] = true
	}

	// The point of sessions: three clients measure at the same time, none is told "busy".
	var wg sync.WaitGroup
	errs := make([]error, clients)
	for i := range opened {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = runClient(context.Background(), bin, Target{Host: "127.0.0.1", Port: opened[i].Port}, 2, false)
		}()
	}
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Errorf("client %d: %v", i, e)
		}
	}

	waitFor(t, "finished sessions to free their slots", func() bool { return s.Active() == 0 })
}

func TestSessionsRefuseBeyondTheLimit(t *testing.T) {
	requireIperf3(t)
	base := freeRange(t, 2)
	s := newTestSessions(t, time.Minute)
	for range 2 {
		if _, err := s.Open(base, 2); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Open(base, 2); !errors.Is(err, ErrSessionsBusy) {
		t.Fatalf("err = %v, want ErrSessionsBusy once every slot is taken", err)
	}
}

func fakeSleepingIperf3(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	bin := filepath.Join(t.TempDir(), "iperf3")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexec sleep 60\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestSessionIsKilledAfterItsLifetime(t *testing.T) {
	s := newTestSessions(t, 300*time.Millisecond)
	s.lookup = func() (string, error) { return fakeSleepingIperf3(t), nil }
	base := freeRange(t, 1)

	if _, err := s.Open(base, 1); err != nil {
		t.Fatal(err)
	}
	if s.Active() != 1 {
		t.Fatalf("active = %d, want 1", s.Active())
	}
	// An unused or endless test must not hold a slot (or the NIC) forever.
	waitFor(t, "the session to be reaped", func() bool { return s.Active() == 0 })
	if _, err := s.Open(base, 1); err != nil {
		t.Fatalf("slot not reusable after the reap: %v", err)
	}
}

func TestSessionsSkipPortsAlreadyInUse(t *testing.T) {
	s := newTestSessions(t, time.Minute)
	s.lookup = func() (string, error) { return fakeSleepingIperf3(t), nil }
	base := freeRange(t, 2)
	l, err := net.Listen("tcp", ":"+strconv.Itoa(base+1))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	got, err := s.Open(base, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got.Port != base+2 {
		t.Fatalf("port = %d, want %d: the foreign listener on %d must be skipped", got.Port, base+2, base+1)
	}
}

func TestSessionsStopAllKillsEverything(t *testing.T) {
	s := newTestSessions(t, time.Minute)
	s.lookup = func() (string, error) { return fakeSleepingIperf3(t), nil }
	base := freeRange(t, 2)
	for range 2 {
		if _, err := s.Open(base, 2); err != nil {
			t.Fatal(err)
		}
	}
	s.StopAll()
	if s.Active() != 0 {
		t.Fatalf("active = %d after StopAll", s.Active())
	}
}

func TestSessionsWithoutBinary(t *testing.T) {
	s := NewSessions()
	s.lookup = func() (string, error) { return "", ErrBinaryNotFound }
	if _, err := s.Open(5201, 4); !errors.Is(err, ErrBinaryNotFound) {
		t.Fatalf("err = %v, want ErrBinaryNotFound", err)
	}
}

func TestSessionsRejectInvalidRange(t *testing.T) {
	s := NewSessions()
	for _, c := range []struct{ base, max int }{{0, 4}, {5201, 0}, {65535, 4}, {5201, -1}} {
		if _, err := s.Open(c.base, c.max); err == nil {
			t.Errorf("base=%d max=%d accepted", c.base, c.max)
		}
	}
}
