package iperf

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func requireIperf3(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("iperf3"); err != nil {
		t.Skip("iperf3 is not installed")
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func portOpen(port int) bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func TestMeasureAgainstManagedServer(t *testing.T) {
	requireIperf3(t)
	port := freePort(t)
	srv := NewServer()
	t.Cleanup(srv.Stop)
	if err := srv.Reconcile(Config{Enable: true, Port: port}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "iperf3 listener", func() bool { return portOpen(port) })

	got, err := Measure(context.Background(), Target{Host: "127.0.0.1", Port: port}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got.UploadMbps <= 0 || got.DownloadMbps <= 0 {
		t.Fatalf("measurement = %+v, want both directions above zero", got)
	}
}

func TestMeasureRefusedConnection(t *testing.T) {
	requireIperf3(t)
	_, err := Measure(context.Background(), Target{Host: "127.0.0.1", Port: freePort(t)}, 1)
	if err == nil || !strings.Contains(err.Error(), "unable to connect to server") {
		t.Fatalf("err = %v, want iperf3's connection error", err)
	}
}

func TestMeasureHonoursContext(t *testing.T) {
	requireIperf3(t)
	port := freePort(t)
	srv := NewServer()
	t.Cleanup(srv.Stop)
	if err := srv.Reconcile(Config{Enable: true, Port: port}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "iperf3 listener", func() bool { return portOpen(port) })

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := Measure(ctx, Target{Host: "127.0.0.1", Port: port}, 10); err == nil {
		t.Fatal("want an error when the context expires mid-test")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("Measure kept running %v after the context expired", elapsed)
	}
}

func TestServerReconcileLifecycle(t *testing.T) {
	requireIperf3(t)
	srv := NewServer()
	t.Cleanup(srv.Stop)
	first, second := freePort(t), freePort(t)

	if err := srv.Reconcile(Config{Enable: true, Port: first}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "listener on first port", func() bool { return portOpen(first) })
	if st := srv.State(); !st.Running || st.Port != first {
		t.Fatalf("state = %+v, want running on %d", st, first)
	}
	pid := srv.pid()

	if err := srv.Reconcile(Config{Enable: true, Port: first}); err != nil {
		t.Fatal(err)
	}
	if srv.pid() != pid {
		t.Fatal("an unchanged config must not restart the running server")
	}

	if err := srv.Reconcile(Config{Enable: true, Port: second}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "listener on second port", func() bool { return portOpen(second) })
	if portOpen(first) {
		t.Fatal("old port is still listening after a port change")
	}

	srv.kill()
	waitFor(t, "crash to be noticed", func() bool { return !srv.State().Running })
	if err := srv.Reconcile(Config{Enable: true, Port: second}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "restart after crash", func() bool { return portOpen(second) })

	if err := srv.Reconcile(Config{Enable: false, Port: second}); err != nil {
		t.Fatal(err)
	}
	if st := srv.State(); st.Running || st.Port != 0 {
		t.Fatalf("state = %+v, want stopped after disabling", st)
	}
	waitFor(t, "listener to close", func() bool { return !portOpen(second) })
}

func TestServerReportsNotRunningWhenPortIsTaken(t *testing.T) {
	requireIperf3(t)
	l, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	taken := l.Addr().(*net.TCPAddr).Port

	srv := NewServer()
	t.Cleanup(srv.Stop)
	_ = srv.Reconcile(Config{Enable: true, Port: taken})
	waitFor(t, "iperf3 to give up", func() bool { return !srv.State().Running })
	if st := srv.State(); st.Port != 0 {
		t.Fatalf("state = %+v, a dead server must not advertise a port", st)
	}
}

func TestReconcileRejectsInvalidPort(t *testing.T) {
	srv := NewServer()
	for _, port := range []int{0, -1, 65536} {
		if err := srv.Reconcile(Config{Enable: true, Port: port}); err == nil {
			t.Errorf("port %d accepted", port)
		}
	}
}

func TestReconcileWithoutBinaryReportsIt(t *testing.T) {
	srv := NewServer()
	srv.lookup = func() (string, error) { return "", ErrBinaryNotFound }
	err := srv.Reconcile(Config{Enable: true, Port: 5201})
	if err != ErrBinaryNotFound {
		t.Fatalf("err = %v, want ErrBinaryNotFound", err)
	}
	if srv.State().Running {
		t.Fatal("server cannot be running without a binary")
	}
}

// iperf3 3.9, still shipped by Debian and Ubuntu LTS, exits with its usage text on
// options newer than it; the server must start with nothing beyond -s and -p.
func TestServerUsesOnlyOptionsOldIperf3Understands(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	port := freePort(t)
	script := filepath.Join(t.TempDir(), "iperf3")
	body := "#!/bin/sh\n[ \"$*\" = \"-s -p " + strconv.Itoa(port) + "\" ] || { echo 'Usage: iperf3 [-s|-c host] [options]' >&2; exit 1; }\nexec sleep 30\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	srv := NewServer()
	srv.lookup = func() (string, error) { return script, nil }
	t.Cleanup(srv.Stop)
	if err := srv.Reconcile(Config{Enable: true, Port: port}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if st := srv.State(); !st.Running || st.Port != port {
		t.Fatalf("state = %+v, want the server to stay up with only -s -p", st)
	}
}

// A fake iperf3 that records the arguments of its server run and advertises
// --idle-timeout in --help only when asked to.
func fakeIperf3(t *testing.T, advertiseIdleTimeout bool) (bin, argsFile string) {
	t.Helper()
	dir := t.TempDir()
	bin, argsFile = filepath.Join(dir, "iperf3"), filepath.Join(dir, "args")
	help := "Usage: iperf3 [-s|-c host] [options]\\n  --rcv-timeout #\\n"
	if advertiseIdleTimeout {
		help += "  --idle-timeout #   restart idle server after # seconds\\n"
	}
	body := "#!/bin/sh\n[ \"$1\" = \"--help\" ] && { printf '" + help + "'; exit 0; }\necho \"$*\" > '" + argsFile + "'\nexec sleep 30\n"
	if err := os.WriteFile(bin, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, argsFile
}

func TestServerAddsIdleTimeoutOnlyWhenIperf3Supports(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	tests := []struct {
		name      string
		supported bool
		wantArgs  string
	}{
		{"binary that knows --idle-timeout gets it", true, "-s -p 5999 --idle-timeout 30"},
		{"older binary is started without it", false, "-s -p 5999"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bin, argsFile := fakeIperf3(t, tt.supported)
			srv := NewServer()
			srv.lookup = func() (string, error) { return bin, nil }
			t.Cleanup(srv.Stop)
			if err := srv.Reconcile(Config{Enable: true, Port: 5999}); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "server to record its arguments", func() bool {
				_, err := os.Stat(argsFile)
				return err == nil
			})
			raw, err := os.ReadFile(argsFile)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.TrimSpace(string(raw)); got != tt.wantArgs {
				t.Fatalf("args = %q, want %q", got, tt.wantArgs)
			}
		})
	}
}
