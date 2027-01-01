package service

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/tlsproxy"
	wgutil "github.com/mhsanaei/3x-ui/v3/internal/util/wireguard"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
	"gorm.io/gorm"
)

var provisionMu sync.Mutex

type ProvisionInboundRequest struct {
	tlsproxy.OLCRTCSettings
	CertificateFile string         `json:"certificateFile"`
	PrivateKeyFile  string         `json:"privateKeyFile"`
	Protocol        model.Protocol `json:"protocol" binding:"required"`
	ServerName      string         `json:"serverName"`
}

// A stable tag makes retries safe even when the caller lost the creation response.
func (s *InboundService) ProvisionInbound(userID int, request ProvisionInboundRequest) (*model.Inbound, bool, error) {
	provisionMu.Lock()
	defer provisionMu.Unlock()
	switch request.Protocol {
	case model.VLESS, model.Trojan, model.Hysteria, model.WireGuard, model.AmneziaWG,
		model.TUIC, model.MASQUE, model.AnyTLS, model.ShadowTLS, model.TrustTunnel, model.Naive, model.OLCRTC:
	default:
		return nil, false, errors.New("unsupported managed protocol")
	}
	if request.Protocol == model.OLCRTC {
		if err := request.OLCRTCSettings.Normalize(); err != nil {
			return nil, false, err
		}
	} else if strings.ContainsAny(request.ServerName, "/: \t\r\n") || request.ServerName == "" {
		return nil, false, errors.New("serverName must be a certificate DNS name")
	}
	tag := "admin-managed-" + string(request.Protocol)
	var existing model.Inbound
	err := database.GetDB().Where("tag = ?", tag).First(&existing).Error
	if err == nil {
		if existing.UserId != userID || existing.NodeID != nil || existing.Protocol != request.Protocol {
			return nil, false, errors.New("managed inbound belongs to a different owner or node")
		}
		if request.Protocol == model.OLCRTC {
			var current tlsproxy.OLCRTCSettings
			if err := json.Unmarshal([]byte(existing.Settings), &current); err != nil {
				return nil, false, err
			}
			if err := current.Normalize(); err != nil || current != request.OLCRTCSettings {
				return nil, false, errors.New("managed inbound already exists with different olcRTC settings")
			}
		}
		return &existing, false, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, false, err
	}
	settings := map[string]any{"clients": []any{}}
	stream := map[string]any{}
	if request.Protocol != model.WireGuard && request.Protocol != model.AmneziaWG && request.Protocol != model.ShadowTLS && request.Protocol != model.OLCRTC {
		certificate, key := strings.TrimSpace(request.CertificateFile), strings.TrimSpace(request.PrivateKeyFile)
		if (certificate == "") != (key == "") {
			return nil, false, errors.New("provide both certificateFile and privateKeyFile")
		}
		if certificate == "" {
			service := &SettingService{}
			var err error
			certificate, err = service.GetCertFile()
			if err != nil {
				return nil, false, err
			}
			key, err = service.GetKeyFile()
			if err != nil {
				return nil, false, err
			}
		}
		if certificate == "" || key == "" {
			return nil, false, errors.New("set certificate and private key paths in the admin server settings, or configure panel TLS certificates")
		}
		for _, path := range []string{certificate, key} {
			if !filepath.IsAbs(path) {
				return nil, false, errors.New("certificate paths must be absolute paths on the hosting server")
			}
			if err := xray.CheckCertFile(path); err != nil {
				return nil, false, err
			}
		}
		if _, err := tls.LoadX509KeyPair(certificate, key); err != nil {
			return nil, false, fmt.Errorf("cannot load TLS certificate and key on this server: %w", err)
		}
		switch request.Protocol {
		case model.AnyTLS, model.Naive, model.TrustTunnel, model.TUIC:
			settings["certificate"], settings["private_key"] = certificate, key
			settings["server_name"], settings["sni"] = request.ServerName, request.ServerName
			if request.Protocol == model.TUIC {
				settings["alpn"] = []string{"h3"}
				settings["congestion_control"] = "cubic"
				settings["udp_relay_mode"] = "native"
			}
		default:
			alpn := []string{"h2", "http/1.1"}
			if request.Protocol == model.Hysteria || request.Protocol == model.MASQUE {
				alpn = []string{"h3"}
			}
			stream = map[string]any{"network": "tcp", "security": "tls", "tlsSettings": map[string]any{
				"serverName": request.ServerName, "alpn": alpn,
				"certificates": []any{map[string]any{"certificateFile": certificate, "keyFile": key}},
			}}
		}
	}
	switch request.Protocol {
	case model.VLESS:
		settings["decryption"] = "none"
		stream["network"] = "xhttp"
		stream["xhttpSettings"] = map[string]any{"path": "/tunnel/vless", "mode": "auto"}
	case model.Hysteria:
		settings["version"] = 2
		stream["network"] = "hysteria"
		stream["hysteriaSettings"] = map[string]any{"version": 2}
	case model.MASQUE:
		settings["address"] = []string{"10.14.0.1/24", "fd14::1/64"}
		stream["network"] = "masque"
		stream["masqueSettings"] = map[string]any{"path": "/.well-known/masque/ip/*/*/"}
	case model.ShadowTLS:
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, false, err
		}
		settings["server_name"] = "www.cloudflare.com"
		settings["handshake_server"] = "www.cloudflare.com:443"
		settings["shadowsocks_password"] = base64.RawURLEncoding.EncodeToString(secret)
	case model.AmneziaWG:
		settings = map[string]any{}
	case model.WireGuard:
		private, _, err := wgutil.GenerateWireguardKeypair()
		if err != nil {
			return nil, false, err
		}
		settings["secretKey"], settings["peers"] = private, []any{}
		settings["subnetIp"], settings["subnetCidr"], settings["mtu"] = "10.8.2.0", 24, 1420
	}
	port, err := managedInboundPort()
	if err != nil {
		return nil, false, err
	}
	settingsJSON, err := json.Marshal(settings)
	listen := ""
	if request.Protocol == model.OLCRTC {
		settingsJSON, err = json.Marshal(tlsproxy.Settings{
			OLCRTCSettings: request.OLCRTCSettings,
			Clients:        []tlsproxy.Client{},
		})
		listen = "127.0.0.1"
	}
	if err != nil {
		return nil, false, err
	}
	streamJSON, err := json.Marshal(stream)
	if err != nil {
		return nil, false, err
	}
	inbound := &model.Inbound{UserId: userID, Protocol: request.Protocol, Tag: tag,
		Remark: "Managed " + string(request.Protocol), Enable: true, Listen: listen, Port: port,
		Settings: string(settingsJSON), StreamSettings: string(streamJSON), Sniffing: "{}", TrafficReset: "never"}
	return s.AddInbound(inbound)
}

func managedInboundPort() (int, error) {
	var inbounds []model.Inbound
	if err := database.GetDB().Where("node_id IS NULL").Find(&inbounds).Error; err != nil {
		return 0, err
	}
	used := map[int]bool{}
	for _, inbound := range inbounds {
		used[inbound.Port] = true
	}
	for range 128 {
		value, err := rand.Int(rand.Reader, big.NewInt(50000))
		if err != nil {
			return 0, err
		}
		port := 10000 + int(value.Int64())
		if used[port] {
			continue
		}
		address := net.JoinHostPort("", strconv.Itoa(port))
		tcp, err := net.Listen("tcp", address)
		if err != nil {
			continue
		}
		udp, err := net.ListenPacket("udp", address)
		_ = tcp.Close()
		if err != nil {
			continue
		}
		_ = udp.Close()
		return port, nil
	}
	return 0, fmt.Errorf("no free managed inbound port found")
}
