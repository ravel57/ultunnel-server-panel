package job

import (
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/tlsproxy"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

// TLSProxyJob converges the embedded AnyTLS, ShadowTLS and TrustTunnel
// listeners with the enabled local inbounds; traffic rides Xray's loopback relay.
type TLSProxyJob struct {
	inboundService service.InboundService
}

// NewTLSProxyJob creates a new TLS proxy reconcile job instance.
func NewTLSProxyJob() *TLSProxyJob {
	return new(TLSProxyJob)
}

// Run reconciles desired TLS proxy inbounds with the running listeners.
func (j *TLSProxyJob) Run() {
	desired, err := j.inboundService.DesiredTLSProxyInstances()
	if err != nil {
		logger.Warning("tlsproxy job: get desired instances failed:", err)
		return
	}
	if err := tlsproxy.GetManager().Reconcile(desired); err != nil {
		logger.Warning("tlsproxy job: reconcile failed:", err)
	}
}
