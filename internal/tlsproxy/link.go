package tlsproxy

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/quic-go/quic-go/quicvarint"
)

func ShareLink(protocol string, settings Settings, host string, port int, user, password, remark string) string {
	if host == "" || password == "" || port < 1 || port > 65535 {
		return ""
	}
	address := net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
	name := settings.ServerName
	if name == "" {
		name = host
	}
	if protocol == "naive" {
		params := url.Values{"sni": {name}}
		if settings.HTTP3 {
			params.Set("quic", "1")
		}
		return "naive+https://" + url.UserPassword(user, password).String() + "@" + address + "?" + params.Encode() + "#" + url.PathEscape(remark)
	}
	if protocol == "trusttunnel" {
		var raw []byte
		add := func(tag uint64, value []byte) {
			raw = quicvarint.Append(raw, tag)
			raw = quicvarint.Append(raw, uint64(len(value)))
			raw = append(raw, value...)
		}
		add(0, []byte{2})
		add(1, []byte(name))
		add(2, []byte(address))
		add(5, []byte(user))
		add(6, []byte(password))
		add(12, []byte(remark))
		transport := byte(1)
		if settings.HTTP3 {
			transport = 2
		}
		add(9, []byte{transport})
		return "tt://?" + base64.RawURLEncoding.EncodeToString(raw)
	}
	if protocol == "shadowtls" {
		if settings.ServerName == "" {
			name, _, _ = net.SplitHostPort(settings.HandshakeServer)
		}
		escape := strings.NewReplacer(`\`, `\\`, ";", `\;`, "=", `\=`)
		plugin := "shadow-tls;version=3;host=" + escape.Replace(name) + ";password=" + escape.Replace(password)
		params := url.Values{"plugin": {plugin}, "uot": {"1"}}
		credential := base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:" + settings.ShadowsocksPassword))
		return "ss://" + credential + "@" + address + "?" + params.Encode() + "#" + url.PathEscape(remark)
	}
	if protocol == "anytls" {
		return "anytls://" + url.User(password).String() + "@" + address + "?" + url.Values{"sni": {name}, "insecure": {"0"}}.Encode() + "#" + url.PathEscape(remark)
	}
	return ""
}

func ClashProxy(protocol string, settings Settings, host string, port int, user, password, name string) map[string]any {
	proxy := map[string]any{"name": name, "server": host, "port": port, "password": password, "udp": true}
	sni := settings.ServerName
	if sni == "" {
		sni = host
	}
	switch protocol {
	case "naive":
		return nil
	case "anytls":
		proxy["type"] = "anytls"
		proxy["sni"] = sni
	case "trusttunnel":
		proxy["type"] = "trusttunnel"
		proxy["username"] = user
		proxy["sni"] = sni
		proxy["quic"] = settings.HTTP3
	case "shadowtls":
		if settings.ServerName == "" {
			sni, _, _ = net.SplitHostPort(settings.HandshakeServer)
		}
		proxy["type"] = "ss"
		proxy["cipher"] = "chacha20-ietf-poly1305"
		proxy["password"] = settings.ShadowsocksPassword
		proxy["plugin"] = "shadow-tls"
		proxy["plugin-opts"] = map[string]any{"version": 3, "host": sni, "password": password}
		proxy["udp-over-tcp"] = true
		proxy["udp-over-tcp-version"] = 2
	default:
		return nil
	}
	proxy["client-fingerprint"] = "chrome"
	return proxy
}

func (i Instance) String() string { return fmt.Sprintf("%s inbound %d", i.Protocol, i.ID) }
