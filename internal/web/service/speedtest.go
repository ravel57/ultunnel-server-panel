package service

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/iperf"
	"github.com/mhsanaei/3x-ui/v3/internal/util/netsafe"
	"gorm.io/gorm"
)

const (
	defaultSpeedtestSeconds = 5
	maxSpeedtestSeconds     = 10
	// A replayed result bounds the bandwidth anonymous callers can make the
	// panel burn on a node, whoever they are and however often they ask.
	speedtestCacheTTL = 30 * time.Second
)

var (
	ErrSpeedtestServerNotFound   = errors.New("speed test server not found")
	ErrSpeedtestDuration         = errors.New("duration must be between 1 and 10 seconds")
	ErrSpeedtestBusy             = errors.New("a speed test to this server is already running")
	ErrSpeedtestIperfUnavailable = errors.New("iperf3 is unavailable on this panel")
	ErrSpeedtestIperfBusy        = errors.New("all speed test slots are in use, try again shortly")
)

// SpeedtestServer is the public view of a node: no address, no remark.
type SpeedtestServer struct {
	Id   int    `json:"id" example:"1"`
	Name string `json:"name" example:"de-fra-1"`
}

// IperfSession is a one-shot iperf3 server opened for a single VPN client.
type IperfSession struct {
	Host             string `json:"host" example:"panel.example.com"`
	Port             int    `json:"port" example:"5203"`
	ExpiresInSeconds int    `json:"expiresInSeconds" example:"60"`
}

// SpeedtestResult is one panel-to-node measurement. Cached results are replays
// of a recent run, stamped with when it really happened.
type SpeedtestResult struct {
	Server          SpeedtestServer `json:"server"`
	DurationSeconds int             `json:"durationSeconds" example:"5"`
	iperf.Measurement
	MeasuredAt int64 `json:"measuredAt" example:"1700000000"`
	Cached     bool  `json:"cached"`
}

// SpeedtestMeasureFunc runs one measurement; production uses iperf.Measure.
type SpeedtestMeasureFunc func(ctx context.Context, target iperf.Target, seconds int) (iperf.Measurement, error)

type speedtestKey struct {
	node    int
	seconds int
}

// SpeedtestService measures the link between this panel and its nodes' iperf3 servers.
type SpeedtestService struct {
	measure  SpeedtestMeasureFunc
	now      func() time.Time
	sessions *iperf.Sessions

	mu      sync.Mutex
	running map[int]struct{}
	cache   map[speedtestKey]SpeedtestResult
}

// NewSpeedtestService returns a service that measures with the system iperf3.
func NewSpeedtestService() *SpeedtestService {
	return &SpeedtestService{
		measure:  iperf.Measure,
		now:      time.Now,
		sessions: iperf.GetSessions(),
		running:  map[int]struct{}{},
		cache:    map[speedtestKey]SpeedtestResult{},
	}
}

// speedtestNodeQuery selects nodes the panel can currently reach and that run an iperf3 server.
func speedtestNodeQuery() *gorm.DB {
	return database.GetDB().Model(&model.Node{}).Where("enable = ? AND status = ? AND iperf_port > 0", true, "online")
}

// Servers lists the nodes a speed test can be run against.
func (s *SpeedtestService) Servers() ([]SpeedtestServer, error) {
	var nodes []model.Node
	if err := speedtestNodeQuery().Order("id").Find(&nodes).Error; err != nil {
		return nil, err
	}
	servers := make([]SpeedtestServer, 0, len(nodes))
	for _, n := range nodes {
		servers = append(servers, SpeedtestServer{Id: n.Id, Name: n.Name})
	}
	return servers, nil
}

// Run measures upload and download to the node with the given id. A zero
// seconds means the default length.
func (s *SpeedtestService) Run(ctx context.Context, nodeID, seconds int) (*SpeedtestResult, error) {
	if seconds == 0 {
		seconds = defaultSpeedtestSeconds
	}
	if seconds < 1 || seconds > maxSpeedtestSeconds {
		return nil, ErrSpeedtestDuration
	}

	var node model.Node
	if err := speedtestNodeQuery().Where("id = ?", nodeID).First(&node).Error; err != nil {
		if database.IsNotFound(err) {
			return nil, ErrSpeedtestServerNotFound
		}
		return nil, err
	}
	host, err := netsafe.NormalizeHost(node.Address)
	if err != nil {
		return nil, err
	}

	key := speedtestKey{node: node.Id, seconds: seconds}
	if cached, ok := s.cached(key); ok {
		return &cached, nil
	}
	if !s.acquire(node.Id) {
		return nil, ErrSpeedtestBusy
	}
	defer s.release(node.Id)

	m, err := s.measure(ctx, iperf.Target{Host: host, Port: node.IperfPort}, seconds)
	if err != nil {
		return nil, err
	}
	res := SpeedtestResult{
		Server:          SpeedtestServer{Id: node.Id, Name: node.Name},
		DurationSeconds: seconds,
		Measurement:     m,
		MeasuredAt:      s.now().Unix(),
	}
	s.mu.Lock()
	s.cache[key] = res
	s.mu.Unlock()
	return &res, nil
}

func (s *SpeedtestService) cached(key speedtestKey) (SpeedtestResult, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, ok := s.cache[key]
	if !ok {
		return SpeedtestResult{}, false
	}
	if s.now().Sub(time.Unix(res.MeasuredAt, 0)) >= speedtestCacheTTL {
		delete(s.cache, key)
		return SpeedtestResult{}, false
	}
	res.Cached = true
	return res, true
}

func (s *SpeedtestService) acquire(nodeID int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, busy := s.running[nodeID]; busy {
		return false
	}
	s.running[nodeID] = struct{}{}
	return true
}

func (s *SpeedtestService) release(nodeID int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.running, nodeID)
}

// OpenIperfSession starts a one-shot iperf3 server for the caller and says where
// to reach it. requestHost, the host the client reached the subscription server
// on, is used unless the operator pinned a public host.
func (s *SpeedtestService) OpenIperfSession(requestHost string) (IperfSession, error) {
	settings := &SettingService{}
	base, err := settings.GetIperfPort()
	if err != nil {
		return IperfSession{}, err
	}
	maxSessions, err := settings.GetIperfMaxSessions()
	if err != nil {
		return IperfSession{}, err
	}
	host, err := settings.GetIperfPublicHost()
	if err != nil {
		return IperfSession{}, err
	}
	if host == "" {
		host = requestHost
	}
	if host == "" {
		return IperfSession{}, ErrSpeedtestIperfUnavailable
	}

	session, err := s.sessions.Open(base, maxSessions)
	switch {
	case err == nil:
		return IperfSession{Host: host, Port: session.Port, ExpiresInSeconds: int(session.ExpiresIn / time.Second)}, nil
	case errors.Is(err, iperf.ErrSessionsBusy):
		return IperfSession{}, ErrSpeedtestIperfBusy
	case errors.Is(err, iperf.ErrBinaryNotFound):
		return IperfSession{}, ErrSpeedtestIperfUnavailable
	default:
		return IperfSession{}, err
	}
}
