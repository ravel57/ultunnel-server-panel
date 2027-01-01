package tlsproxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/tuic"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
	"github.com/openlibrecommunity/olcrtc/ultunnelserver"
)

type OLCRTCSettings struct {
	Provider      string `json:"provider,omitempty"`
	ProviderToken string `json:"provider_token,omitempty"`
	Room          string `json:"room,omitempty"`
	Transport     string `json:"transport,omitempty"`
	UDP           bool   `json:"udp,omitempty"`
}

func (s *OLCRTCSettings) Normalize() error {
	s.Room = strings.TrimSpace(s.Room)
	if s.Room == "" || strings.ContainsAny(s.Room, " \t\r\n") {
		return errors.New("olcRTC requires a room ID or link without whitespace")
	}
	s.Provider = strings.ToLower(strings.TrimSpace(s.Provider))
	if s.Provider == "" {
		s.Provider = "jitsi"
	}
	if err := olcrtcserver.ValidateProvider(s.Provider); err != nil {
		return fmt.Errorf("invalid olcRTC provider: %w", err)
	}
	s.Transport = strings.ToLower(strings.TrimSpace(s.Transport))
	switch s.Transport {
	case "":
		s.Transport = "datachannel"
	case "datachannel", "vp8channel", "seichannel":
	default:
		return errors.New("olcRTC transport must be datachannel, vp8channel or seichannel")
	}
	if s.UDP && s.Transport == "seichannel" {
		return errors.New("olcRTC UDP requires datachannel or vp8channel")
	}
	s.ProviderToken = strings.TrimSpace(s.ProviderToken)
	return nil
}

func NewOLCRTCKey() string {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return hex.EncodeToString(key)
}

func ValidateOLCRTCKey(key string) error {
	decoded, err := hex.DecodeString(key)
	if err != nil || len(decoded) != 32 {
		return errors.New("olcRTC client key must be 32 bytes encoded as hexadecimal")
	}
	return nil
}

const OLCRTCRelayUser = "olcrtc:relay"

type olcrtcCounters struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

type olcrtcServer struct {
	cancel context.CancelFunc
	done   chan struct{}
	url    string
	emails map[string]string
	last   map[string]olcrtcCounters
}

func startOLCRTC(inst Instance) (*olcrtcServer, error) {
	keys := make([]string, 0, len(inst.Clients))
	emails := make(map[string]string, len(inst.Clients))
	for _, client := range inst.Clients {
		id, err := olcrtcserver.KeyID(client.Password)
		if err != nil {
			return nil, errors.New("invalid olcRTC client key")
		}
		if _, exists := emails[id]; exists {
			return nil, errors.New("olcRTC key identifiers must be unique")
		}
		keys = append(keys, client.Password)
		emails[id] = client.Email
	}

	stats := net.JoinHostPort("127.0.0.1", strconv.Itoa(inst.Port))
	listener, err := net.Listen("tcp4", stats)
	if err != nil {
		return nil, fmt.Errorf("olcRTC stats listen: %w", err)
	}
	_ = listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	rt := &olcrtcServer{cancel: cancel, done: make(chan struct{}), url: "http://" + stats + "/stats",
		emails: emails, last: make(map[string]olcrtcCounters)}
	cfg := olcrtcserver.Config{
		Provider: inst.Provider, ProviderToken: inst.ProviderToken, Room: inst.Room,
		Transport: inst.Transport, UDP: inst.UDP, Keys: keys, StatsListen: stats,
		ProxyPort: inst.RelayPort(), ProxyUser: OLCRTCRelayUser, ProxyPassword: tuic.SocksPassword(),
	}
	go func() {
		defer close(rt.done)
		if err := olcrtcserver.Run(ctx, cfg); err != nil && ctx.Err() == nil {
			logger.Warningf("olcRTC inbound %d stopped: %v", inst.ID, err)
		}
	}()
	return rt, nil
}

func (s *olcrtcServer) Running() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

func (s *olcrtcServer) Close() error {
	s.cancel()
	<-s.done
	return nil
}

var olcrtcStatsClient = &http.Client{
	Timeout:       time.Second,
	Transport:     &http.Transport{},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (s *olcrtcServer) collect() []*xray.ClientTraffic {
	if !s.Running() {
		return nil
	}
	response, err := olcrtcStatsClient.Get(s.url)
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil
	}
	var stats struct {
		Keys map[string]olcrtcCounters `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&stats); err != nil {
		return nil
	}
	var traffic []*xray.ClientTraffic
	for key, current := range stats.Keys {
		email, ok := s.emails[key]
		if !ok {
			continue
		}
		last := s.last[key]
		if current.Up < last.Up || current.Down < last.Down {
			continue
		}
		s.last[key] = current
		if up, down := current.Up-last.Up, current.Down-last.Down; up != 0 || down != 0 {
			traffic = append(traffic, &xray.ClientTraffic{Email: email, Up: up, Down: down})
		}
	}
	return traffic
}
