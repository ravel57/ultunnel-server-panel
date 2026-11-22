package entity

import (
	"strings"
	"testing"
)

func TestCheckValidSmtpFrom(t *testing.T) {
	base := func() *AllSetting {
		return &AllSetting{WebPort: 2053, SubPort: 2096}
	}

	for _, v := range []string{"", "panel@example.com"} {
		s := base()
		s.SmtpFrom = v
		if err := s.CheckValid(); err != nil {
			t.Errorf("CheckValid with smtpFrom=%q: unexpected error %v", v, err)
		}
	}

	for _, v := range []string{
		"not-an-address",
		"panel@example.com\r\nBcc: evil@example.com",
		"a@b\nSubject: injected",
	} {
		s := base()
		s.SmtpFrom = v
		if err := s.CheckValid(); err == nil {
			t.Errorf("CheckValid with smtpFrom=%q: want error, got nil", v)
		}
	}
}

func TestCheckValidWildcardListenPortConflict(t *testing.T) {
	s := &AllSetting{WebPort: 2053, SubPort: 2053, WebListen: "0.0.0.0", SubListen: ""}
	if err := s.CheckValid(); err == nil {
		t.Error("CheckValid must reject the same port bound on 0.0.0.0 and \"\" (both wildcard)")
	}

	ok := &AllSetting{WebPort: 2053, SubPort: 2053, WebListen: "127.0.0.1", SubListen: "192.168.1.1"}
	if err := ok.CheckValid(); err != nil {
		t.Errorf("distinct specific listens on the same port should be allowed: %v", err)
	}
}

// The allowlist and the trusted-proxy list share one validator, so this also
// pins that each list still reports its own message (#5378).
func TestCheckValidIPOrCIDRLists(t *testing.T) {
	base := func() *AllSetting {
		return &AllSetting{WebPort: 2053, SubPort: 2096}
	}

	for _, v := range []string{"", "203.0.113.10", "198.51.100.0/24", " 203.0.113.10 , 2001:db8::/32 ", "203.0.113.10,,"} {
		s := base()
		s.IpLimitAllowlist = v
		if err := s.CheckValid(); err != nil {
			t.Errorf("ipLimitAllowlist=%q: unexpected error %v", v, err)
		}
	}

	for _, v := range []string{"nonsense", "203.0.113.10/33", "203.0.113.10, oops"} {
		s := base()
		s.IpLimitAllowlist = v
		err := s.CheckValid()
		if err == nil {
			t.Errorf("ipLimitAllowlist=%q: want error, got nil", v)
			continue
		}
		if !strings.Contains(err.Error(), "IP limit allowlist entry is not valid:") {
			t.Errorf("ipLimitAllowlist=%q: error %q does not name the setting", v, err)
		}
	}

	s := base()
	s.TrustedProxyCIDRs = "127.0.0.1/32, bogus"
	err := s.CheckValid()
	if err == nil || !strings.Contains(err.Error(), "trusted proxy CIDR is not valid: bogus") {
		t.Errorf("trustedProxyCIDRs error = %v, want it to name the trusted-proxy list and the bad entry", err)
	}
}

// A schedule the scheduler cannot parse used to be saved anyway, and the report
// or sync job then silently never ran.
func TestCheckValidSchedules(t *testing.T) {
	set := map[string]func(*AllSetting, string){
		"tgRunTime":      func(s *AllSetting, v string) { s.TgRunTime = v },
		"discordRunTime": func(s *AllSetting, v string) { s.DiscordRunTime = v },
		"ldapSyncCron":   func(s *AllSetting, v string) { s.LdapSyncCron = v },
	}
	for name, apply := range set {
		for _, v := range []string{"", "@daily", "30 8 * * *", "0 30 8 * * *", "@every 1m"} {
			s := &AllSetting{WebPort: 2053, SubPort: 2096}
			apply(s, v)
			if err := s.CheckValid(); err != nil {
				t.Errorf("%s=%q: unexpected error %v", name, v, err)
			}
		}
		s := &AllSetting{WebPort: 2053, SubPort: 2096}
		apply(s, "every morning")
		err := s.CheckValid()
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s=%q: want an error naming %s, got %v", name, "every morning", name, err)
		}
	}
}

func TestCheckValidIperf(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*AllSetting)
		wantErr string
	}{
		{"enabled on a normal port", func(s *AllSetting) { s.IperfEnable, s.IperfPort = true, 5201 }, ""},
		{"disabled ignores a zero port", func(s *AllSetting) { s.IperfEnable, s.IperfPort = false, 0 }, ""},
		{"enabled with port zero", func(s *AllSetting) { s.IperfEnable, s.IperfPort = true, 0 }, "iperf port"},
		{"enabled above 65535", func(s *AllSetting) { s.IperfEnable, s.IperfPort = true, 65536 }, "iperf port"},
		// iperf3 binds the wildcard address, so it collides with any listen on that port.
		{"enabled on the panel port", func(s *AllSetting) { s.IperfEnable, s.IperfPort = true, 2053 }, "iperf port"},
		{"enabled on the subscription port", func(s *AllSetting) { s.IperfEnable, s.IperfPort = true, 2096 }, "iperf port"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &AllSetting{WebPort: 2053, SubPort: 2096}
			tt.mutate(s)
			err := s.CheckValid()
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestCheckValidIperfPublicHost(t *testing.T) {
	for _, host := range []string{"", "speed.example.com", "203.0.113.7", "2001:db8::1"} {
		s := &AllSetting{WebPort: 2053, SubPort: 2096, IperfPublicHost: host}
		if err := s.CheckValid(); err != nil {
			t.Errorf("host %q rejected: %v", host, err)
		}
	}
	for _, host := range []string{"speed.example.com/path", "http://speed.example.com", "a b", "speed.example.com:5201"} {
		s := &AllSetting{WebPort: 2053, SubPort: 2096, IperfPublicHost: host}
		if err := s.CheckValid(); err == nil || !strings.Contains(err.Error(), "iperf public host") {
			t.Errorf("host %q: err = %v, want an iperf public host error", host, err)
		}
	}
}

func TestCheckValidIperfSessionRange(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*AllSetting)
		wantErr string
	}{
		{"public sessions on a clear range", func(s *AllSetting) { s.IperfPublicEnable, s.IperfPort, s.IperfMaxSessions = true, 5201, 8 }, ""},
		{"max sessions is ignored while public is off", func(s *AllSetting) { s.IperfEnable, s.IperfPort, s.IperfMaxSessions = true, 5201, 0 }, ""},
		{"public without a session count", func(s *AllSetting) { s.IperfPublicEnable, s.IperfPort, s.IperfMaxSessions = true, 5201, 0 }, "iperf max sessions"},
		{"public with too many sessions", func(s *AllSetting) {
			s.IperfPublicEnable, s.IperfPort, s.IperfMaxSessions = true, 5201, MaxIperfSessions+1
		}, "iperf max sessions"},
		// The sessions occupy the ports after iperfPort, so they can collide with the panel's own.
		{"range swallows the web port", func(s *AllSetting) { s.IperfPublicEnable, s.IperfPort, s.IperfMaxSessions = true, 2050, 8 }, "must not include"},
		{"range swallows the sub port", func(s *AllSetting) { s.IperfPublicEnable, s.IperfPort, s.IperfMaxSessions = true, 2090, 8 }, "must not include"},
		{"range runs past 65535", func(s *AllSetting) { s.IperfPublicEnable, s.IperfPort, s.IperfMaxSessions = true, 65530, 8 }, "65535"},
		{"public alone validates the base port", func(s *AllSetting) { s.IperfPublicEnable, s.IperfPort, s.IperfMaxSessions = true, 0, 8 }, "65535"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &AllSetting{WebPort: 2053, SubPort: 2096}
			tt.mutate(s)
			err := s.CheckValid()
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}
