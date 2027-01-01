package tlsproxy

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/tuic"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

type Client struct {
	LimitIP  int    `json:"limitIp"`
	Email    string `json:"email"`
	Password string `json:"password"`
	Enable   *bool  `json:"enable,omitempty"`
}

type Settings struct {
	OLCRTCSettings
	Certificate         string   `json:"certificate"`
	PrivateKey          string   `json:"private_key"`
	ServerName          string   `json:"server_name"`
	HandshakeServer     string   `json:"handshake_server"`
	ShadowsocksPassword string   `json:"shadowsocks_password"`
	HTTP3               bool     `json:"http3"`
	Clients             []Client `json:"clients"`
}

type Instance struct {
	Settings
	ID       int
	Tag      string
	Protocol model.Protocol
	Listen   string
	Port     int
}

func Supports(protocol model.Protocol) bool {
	return protocol == "anytls" || protocol == "shadowtls" || protocol == "trusttunnel" || protocol == "naive" || protocol == model.OLCRTC
}

func Parse(ib *model.Inbound) (Instance, error) {
	if ib == nil || !Supports(ib.Protocol) {
		return Instance{}, errors.New("unsupported TLS proxy protocol")
	}
	inst := Instance{ID: ib.Id, Tag: ib.Tag, Protocol: ib.Protocol, Listen: ib.Listen, Port: ib.Port}
	if err := json.Unmarshal([]byte(ib.Settings), &inst.Settings); err != nil {
		return inst, fmt.Errorf("%s settings: %w", ib.Protocol, err)
	}
	if inst.Port < 1 || inst.Port > 65535 {
		return inst, errors.New("TLS proxy port must be between 1 and 65535")
	}
	if inst.Listen != "" && net.ParseIP(inst.Listen) == nil {
		return inst, errors.New("TLS proxy listen must be an IP address")
	}
	if inst.Protocol == model.OLCRTC {
		if err := inst.OLCRTCSettings.Normalize(); err != nil {
			return inst, err
		}
	} else if inst.Protocol == "shadowtls" {
		host, port, err := net.SplitHostPort(inst.HandshakeServer)
		n, _ := strconv.Atoi(port)
		if err != nil || host == "" || n < 1 || n > 65535 {
			return inst, errors.New("ShadowTLS handshake_server must be host:port")
		}
		if inst.ShadowsocksPassword == "" {
			return inst, errors.New("ShadowTLS requires an inner Shadowsocks password")
		}
	} else if inst.Certificate == "" || inst.PrivateKey == "" {
		return inst, errors.New("TLS proxy requires certificate and private_key")
	}
	emails, passwords := map[string]bool{}, map[string]bool{}
	clients := make([]Client, 0, len(inst.Clients))
	for _, c := range inst.Clients {
		if len(c.Email) == 0 || len(c.Email) > 255 || strings.Contains(c.Email, ":") {
			return inst, errors.New("TLS proxy client email must contain 1 to 255 bytes without a colon")
		}
		if c.LimitIP < 0 {
			return inst, errors.New("client IP limit cannot be negative")
		}
		if c.Password == "" {
			return inst, errors.New("TLS proxy client password is required")
		}
		if inst.Protocol == model.OLCRTC {
			if err := ValidateOLCRTCKey(c.Password); err != nil {
				return inst, err
			}
			c.Password = strings.ToLower(c.Password)
			if c.LimitIP != 0 {
				return inst, errors.New("olcRTC does not support client IP limits")
			}
		}
		if emails[c.Email] {
			return inst, errors.New("duplicate client email")
		}
		emails[c.Email] = true
		if inst.Protocol != "trusttunnel" && inst.Protocol != "naive" && passwords[c.Password] {
			return inst, errors.New("duplicate password cannot identify a TLS proxy client")
		}
		passwords[c.Password] = true
		if c.Enable == nil || *c.Enable {
			clients = append(clients, c)
		}
	}
	inst.Clients = clients
	return inst, nil
}

func (i Instance) Address() string { return net.JoinHostPort(i.Listen, strconv.Itoa(i.Port)) }
func (i Instance) RelayPort() int  { return tuic.SOCKSPortForInbound(i.ID) }
func (i Instance) TLSConfig() (*tls.Config, error) {
	var cert tls.Certificate
	var err error
	if strings.Contains(i.Certificate, "-----BEGIN ") && strings.Contains(i.PrivateKey, "-----BEGIN ") {
		cert, err = tls.X509KeyPair([]byte(i.Certificate), []byte(i.PrivateKey))
	} else {
		for _, path := range []string{i.Certificate, i.PrivateKey} {
			if err := xray.CheckCertFile(path); err != nil {
				return nil, err
			}
		}
		cert, err = tls.LoadX509KeyPair(i.Certificate, i.PrivateKey)
	}
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}, nil
}
