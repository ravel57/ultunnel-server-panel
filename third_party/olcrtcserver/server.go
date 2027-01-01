// Package olcrtcserver exposes the pinned olcRTC key-ring and metering options to the panel.
package olcrtcserver

import (
	"context"

	"github.com/openlibrecommunity/olcrtc/internal/auth"
	"github.com/openlibrecommunity/olcrtc/internal/crypto"
	"github.com/openlibrecommunity/olcrtc/internal/server"
	"github.com/openlibrecommunity/olcrtc/pkg/olcrtc/tunnel"
)

type Config struct {
	Provider, Room, ProviderToken, Transport string
	Keys                                     []string
	UDP                                      bool
	StatsListen                              string
	ProxyPort                                int
	ProxyUser, ProxyPassword                 string
}

func ValidateProvider(provider string) error {
	tunnel.RegisterDefaults()
	_, err := auth.Get(provider)
	return err
}

func KeyID(key string) (string, error) {
	return crypto.KeyIDFromHex(key)
}

func Run(ctx context.Context, cfg Config) error {
	tunnel.RegisterDefaults()
	return server.Run(ctx, server.Config{
		Provider: cfg.Provider, RoomURL: cfg.Room, ProviderToken: cfg.ProviderToken,
		Transport: cfg.Transport, Keys: cfg.Keys, UDPDisabled: !cfg.UDP,
		StatsListen:    cfg.StatsListen,
		SOCKSProxyAddr: "127.0.0.1", SOCKSProxyPort: cfg.ProxyPort,
		SOCKSProxyUser: cfg.ProxyUser, SOCKSProxyPass: cfg.ProxyPassword,
	})
}
