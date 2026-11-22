package job

import (
	"github.com/mhsanaei/3x-ui/v3/internal/iperf"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

// IperfJob keeps the panel's iperf3 server in line with the iperf settings and
// brings it back if it died.
type IperfJob struct {
	settingService service.SettingService
	lastErr        string
}

// NewIperfJob creates the iperf reconcile job.
func NewIperfJob() *IperfJob {
	return new(IperfJob)
}

// Run applies the stored settings to the managed iperf3 server.
func (j *IperfJob) Run() {
	enable, err := j.settingService.GetIperfEnable()
	if err != nil {
		logger.Warning("iperf job: read iperfEnable failed:", err)
		return
	}
	port, err := j.settingService.GetIperfPort()
	if err != nil {
		logger.Warning("iperf job: read iperfPort failed:", err)
		return
	}
	err = iperf.GetServer().Reconcile(iperf.Config{Enable: enable, Port: port})
	if err == nil {
		j.lastErr = ""
		return
	}
	// Repeats every tick until fixed; one log line per distinct failure is enough.
	if msg := err.Error(); msg != j.lastErr {
		j.lastErr = msg
		logger.Warning("iperf job:", err)
	}
}
