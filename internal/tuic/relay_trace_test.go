package tuic

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSocksRelayTraceStages(t *testing.T) {
	for _, failAuth := range []bool{false, true} {
		t.Run(map[bool]string{false: "connected", true: "auth_error"}[failAuth], func(t *testing.T) {
			endpoint, cleanup := startMockSocks5Server(t, "trace-user", "trace-password")
			defer cleanup()
			relay := &SocksRelay{Addr: endpoint, Password: "trace-password"}
			if failAuth {
				relay.Password = "wrong-password"
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			var stages []string
			var lastError error
			ctx = WithRelayTrace(ctx, func(stage, address string, err error) {
				stages = append(stages, stage)
				lastError = err
				if strings.Contains(address, "password") || strings.Contains(address, "trace-user") {
					t.Error("trace contains credentials")
				}
			})
			conn, err := relay.DialTCP(ctx, "trace-user", &Address{Type: AddrTypeIPv4, IP: net.IPv4(127, 0, 0, 1), Port: 443})
			if conn != nil {
				conn.Close()
			}
			want := "socket.begin,socket.end,auth.begin,auth.end,connect.begin,connect.reply"
			if failAuth {
				want = "socket.begin,socket.end,auth.begin,auth.end"
				if err == nil || lastError == nil {
					t.Fatal("missing auth failure")
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if strings.Join(stages, ",") != want {
				t.Fatalf("stages=%v", stages)
			}
		})
	}
}
