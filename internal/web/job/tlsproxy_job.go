package job

import (
	"sync"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/tlsproxy"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

// TLSProxyJob reconciles the native proxy runtimes and persists olcRTC key traffic.
type TLSProxyJob struct {
	inboundService service.InboundService
	runMu          sync.Mutex
}

// NewTLSProxyJob creates a new TLS proxy reconcile job instance.
func NewTLSProxyJob() *TLSProxyJob {
	return new(TLSProxyJob)
}

// Run reconciles desired TLS proxy inbounds with the running listeners.
func (j *TLSProxyJob) Run() {
	j.runMu.Lock()
	defer j.runMu.Unlock()
	if err := j.FlushOLCRTCTraffic(); err != nil {
		logger.Warning("persist olcRTC traffic failed:", err)
	}
	desired, err := j.inboundService.DesiredTLSProxyInstances()
	if err != nil {
		logger.Warning("tlsproxy job: get desired instances failed:", err)
		return
	}
	if err := tlsproxy.GetManager().Reconcile(desired); err != nil {
		logger.Warning("tlsproxy job: reconcile failed:", err)
	}
}

func (j *TLSProxyJob) FlushOLCRTCTraffic() error {
	manager := tlsproxy.GetManager()
	traffic := manager.CollectOLCRTCTraffic()
	if len(traffic) == 0 {
		return nil
	}
	_, _, err := j.inboundService.AddTraffic(nil, traffic)
	if err != nil {
		manager.RequeueOLCRTCTraffic(traffic)
	}
	return err
}
