package tlsproxy

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"sync"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/tuic"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

type runningProxy interface {
	Running() bool
	Close() error
}

type managed struct {
	server      runningProxy
	fingerprint [32]byte
}
type Manager struct {
	mu             sync.Mutex
	servers        map[int]managed
	pendingTraffic []*xray.ClientTraffic
}

var global = &Manager{servers: make(map[int]managed)}

func GetManager() *Manager { return global }
func (m *Manager) Ensure(inst Instance) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ensure(inst)
}

func (m *Manager) ensure(inst Instance) error {
	if len(inst.Clients) == 0 {
		m.remove(inst.ID)
		return nil
	}
	raw, _ := json.Marshal(inst)
	for _, path := range []string{inst.Certificate, inst.PrivateKey} {
		if xray.CheckCertFile(path) == nil {
			if content, err := os.ReadFile(path); err == nil {
				raw = append(raw, content...)
			}
		}
	}
	fingerprint := sha256.Sum256(raw)
	if previous, ok := m.servers[inst.ID]; ok && previous.fingerprint == fingerprint && previous.server.Running() {
		return nil
	}
	m.remove(inst.ID)
	var server runningProxy
	if inst.Protocol == model.OLCRTC {
		var err error
		server, err = startOLCRTC(inst)
		if err != nil {
			return err
		}
	} else {
		relay := &tuic.SocksRelay{Addr: fmt.Sprintf("127.0.0.1:%d", inst.RelayPort()), Password: tuic.SocksPassword()}
		tlsServer := NewServer(inst, relay)
		if err := tlsServer.Start(); err != nil {
			_ = tlsServer.Close()
			return err
		}
		server = tlsServer
	}
	if m.servers == nil {
		m.servers = make(map[int]managed)
	}
	m.servers[inst.ID] = managed{server: server, fingerprint: fingerprint}
	return nil
}

func (m *Manager) remove(id int) {
	if old, ok := m.servers[id]; ok {
		if rtc, ok := old.server.(*olcrtcServer); ok {
			m.pendingTraffic = append(m.pendingTraffic, rtc.collect()...)
		}
		_ = old.server.Close()
		delete(m.servers, id)
	}
}
func (m *Manager) Remove(id int) { m.mu.Lock(); defer m.mu.Unlock(); m.remove(id) }
func (m *Manager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id := range m.servers {
		m.remove(id)
	}
}

func (m *Manager) Reconcile(instances []Instance) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	wanted := make(map[int]bool, len(instances))
	for _, inst := range instances {
		wanted[inst.ID] = true
	}
	for id := range m.servers {
		if !wanted[id] {
			m.remove(id)
		}
	}
	var first error
	for _, inst := range instances {
		if err := m.ensure(inst); err != nil && first == nil {
			first = fmt.Errorf("%s inbound %d: %w", inst.Protocol, inst.ID, err)
		}
	}
	return first
}

func (m *Manager) CollectOLCRTCTraffic() []*xray.ClientTraffic {
	m.mu.Lock()
	defer m.mu.Unlock()
	traffic := m.pendingTraffic
	m.pendingTraffic = nil
	for _, instance := range m.servers {
		if rtc, ok := instance.server.(*olcrtcServer); ok {
			traffic = append(traffic, rtc.collect()...)
		}
	}
	return traffic
}

func (m *Manager) RequeueOLCRTCTraffic(traffic []*xray.ClientTraffic) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pendingTraffic = append(m.pendingTraffic, traffic...)
}
