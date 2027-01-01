package service

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/tlsproxy"
	"github.com/mhsanaei/3x-ui/v3/internal/tuic"
	"github.com/mhsanaei/3x-ui/v3/internal/util/json_util"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

func (s *InboundService) DesiredTLSProxyInstances() ([]tlsproxy.Instance, error) {
	if isManuallyStopped.Load() {
		return nil, nil
	}
	var rows []*model.Inbound
	db := database.GetDB()
	if err := db.Where("protocol IN ? AND enable = ? AND node_id IS NULL", []model.Protocol{model.AnyTLS, model.ShadowTLS, model.TrustTunnel, model.Naive, model.OLCRTC}, true).Find(&rows).Error; err != nil {
		return nil, err
	}
	reserved, err := templateInboundTags()
	if err != nil {
		return nil, err
	}
	instances := make([]tlsproxy.Instance, 0, len(rows))
	for _, ib := range rows {
		if _, conflict := reserved[ib.Tag]; conflict {
			continue
		}
		built, err := s.buildInboundForLocalRuntime(db, ib)
		if err != nil {
			return nil, err
		}
		inst, err := tlsproxy.Parse(built)
		if err != nil {
			return nil, err
		}
		instances = append(instances, inst)
	}
	return instances, nil
}

func (s *InboundService) applyLocalTLSProxy(id int) {
	ib, err := s.GetInbound(id)
	if err != nil || ib == nil || ib.NodeID != nil || !tlsproxy.Supports(ib.Protocol) {
		return
	}
	built, err := s.buildInboundForLocalRuntime(database.GetDB(), ib)
	if err != nil {
		logger.Warning("TLS proxy apply:", err)
		return
	}
	rt, err := s.runtimeFor(ib)
	if err == nil {
		err = rt.UpdateInbound(context.Background(), ib, built)
	}
	if err != nil {
		logger.Warning("TLS proxy apply:", err)
	}
}

func injectTLSProxyRelays(cfg *xray.Config, rows []*model.Inbound) error {
	for _, ib := range rows {
		if !ib.Enable || ib.NodeID != nil || !tlsproxy.Supports(ib.Protocol) {
			continue
		}
		inst, err := tlsproxy.Parse(ib)
		if err != nil {
			return err
		}
		emails := make([]string, 0, len(inst.Clients))
		for _, c := range inst.Clients {
			emails = append(emails, c.Email)
		}
		if ib.Protocol == model.OLCRTC {
			emails = []string{tlsproxy.OLCRTCRelayUser}
		}
		settings, err := tuic.SocksInboundSettings(emails, tuic.SocksPassword(), 0)
		if err != nil {
			return err
		}
		for _, existing := range cfg.InboundConfigs {
			if existing.Tag == ib.Tag {
				return fmt.Errorf("TLS proxy relay tag %q conflicts with another inbound", ib.Tag)
			}
		}
		cfg.InboundConfigs = append(cfg.InboundConfigs, xray.InboundConfig{Listen: json_util.RawMessage(`"127.0.0.1"`), Port: inst.RelayPort(), Protocol: "socks", Tag: ib.Tag, Settings: settings, Sniffing: json_util.RawMessage(tuicEgressSniffingSettings)})
	}
	return nil
}

func validateTLSProxy(ib *model.Inbound) error {
	if !tlsproxy.Supports(ib.Protocol) {
		return nil
	}
	inst, err := tlsproxy.Parse(ib)
	if err != nil {
		return err
	}
	if ib.NodeID == nil && ib.Protocol != model.ShadowTLS && ib.Protocol != model.OLCRTC {
		_, err = inst.TLSConfig()
	}
	return err
}

func validateTLSProxyClients(protocol model.Protocol, clients []model.Client) error {
	if !tlsproxy.Supports(protocol) {
		return nil
	}
	raw, _ := json.Marshal(map[string]any{"certificate": "cert", "private_key": "key", "handshake_server": "example.org:443", "shadowsocks_password": "inner", "room": "https://meet.example.org/validation", "clients": clients})
	_, err := tlsproxy.Parse(&model.Inbound{Protocol: protocol, Port: 443, Settings: string(raw)})
	return err
}
