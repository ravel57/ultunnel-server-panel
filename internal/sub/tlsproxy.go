package sub

import (
	"encoding/json"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/tlsproxy"
)

func (s *SubService) genTLSProxyLink(ib *model.Inbound, email string) string {
	client, ok := s.clientForLink(ib, email)
	if !ok {
		return ""
	}
	var settings tlsproxy.Settings
	if json.Unmarshal([]byte(ib.Settings), &settings) != nil {
		return ""
	}
	stream := unmarshalStreamSettings(ib.StreamSettings)
	proxies, _ := stream["externalProxy"].([]any)
	if len(proxies) == 0 {
		return tlsproxy.ShareLink(string(ib.Protocol), settings, s.resolveInboundAddress(ib), ib.Port, email, client.Password, s.genRemark(ib, email, "", ""))
	}
	links := make([]string, 0, len(proxies))
	for _, raw := range proxies {
		ep, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		host, _ := ep["dest"].(string)
		port, _ := ep["port"].(float64)
		current := settings
		if sni, ok := externalProxySNI(ep); ok {
			current.ServerName = sni
		}
		link := tlsproxy.ShareLink(string(ib.Protocol), current, host, int(port), email, client.Password, s.endpointRemark(ib, email, ep, ""))
		if link != "" {
			links = append(links, link)
		}
	}
	return strings.Join(links, "\n")
}

func (s *SubClashService) buildTLSProxy(sub *SubService, ib *model.Inbound, client model.Client, ep map[string]any) map[string]any {
	var settings tlsproxy.Settings
	if json.Unmarshal([]byte(ib.Settings), &settings) != nil {
		return nil
	}
	host := sub.resolveInboundAddress(ib)
	port := ib.Port
	if value, ok := ep["dest"].(string); ok && value != "" {
		host = value
	}
	if value, ok := ep["port"].(float64); ok && value > 0 {
		port = int(value)
	}
	if sni, ok := externalProxySNI(ep); ok {
		settings.ServerName = sni
	}
	return tlsproxy.ClashProxy(string(ib.Protocol), settings, host, port, client.Email, client.Password, sub.endpointRemark(ib, client.Email, ep, ""))
}
