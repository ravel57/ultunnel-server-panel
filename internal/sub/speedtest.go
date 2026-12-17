package sub

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"github.com/mhsanaei/3x-ui/v3/internal/iperf"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

// speedtester is what the public speed-test routes need from the service.
type speedtester interface {
	OpenIperfSession(requestHost string) (service.IperfSession, error)
	Servers() ([]service.SpeedtestServer, error)
	Run(ctx context.Context, nodeID, seconds int) (*service.SpeedtestResult, error)
}

// speedtestRetryAfter is the Retry-After for a busy server: a test is at most
// the longest duration per direction plus start-up, so this is a safe upper bound.
const speedtestRetryAfter = "30"

// Sessions end within a test or two; clients should retry soon, not after a full minute.
const speedtestSessionRetryAfter = "10"

// registerSpeedtestRoutes mounts the unauthenticated speed-test API on g:
// POST speedtest/iperf/session (a one-shot iperf3 server for the caller), GET speedtest/servers
// and POST speedtest/servers/:id/run (panel-to-node measurement).
func registerSpeedtestRoutes(g *gin.RouterGroup, st speedtester, requestHost func(*gin.Context) string, isEnabled ...func() bool) {
	var check func() bool
	if len(isEnabled) > 0 {
		check = isEnabled[0]
	}
	gSpeed := g.Group("speedtest", setNoCacheHeaders, func(c *gin.Context) {
		if check != nil && !check() {
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		c.Next()
	})
	gSpeed.POST("iperf/session", func(c *gin.Context) {
		session, err := st.OpenIperfSession(requestHost(c))
		switch {
		case err == nil:
			c.JSON(http.StatusOK, session)
		case errors.Is(err, service.ErrSpeedtestIperfBusy):
			c.Header("Retry-After", speedtestSessionRetryAfter)
			c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
		case errors.Is(err, service.ErrSpeedtestIperfUnavailable):
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		default:
			logger.Warning("speedtest: open iperf session failed:", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "internal error"})
		}
	})
	gSpeed.GET("servers", func(c *gin.Context) {
		servers, err := st.Servers()
		if err != nil {
			logger.Warning("speedtest: list servers failed:", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "internal error"})
			return
		}
		if servers == nil {
			servers = []service.SpeedtestServer{}
		}
		c.JSON(http.StatusOK, gin.H{"servers": servers})
	})
	gSpeed.POST("servers/:id/run", func(c *gin.Context) {
		runSpeedtest(c, st)
	})
}

func runSpeedtest(c *gin.Context, st speedtester) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": service.ErrSpeedtestServerNotFound.Error()})
		return
	}
	seconds := 0
	if raw := c.Query("duration"); raw != "" {
		if seconds, err = strconv.Atoi(raw); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": service.ErrSpeedtestDuration.Error()})
			return
		}
	}

	res, err := st.Run(c.Request.Context(), id, seconds)
	switch {
	case err == nil:
		c.JSON(http.StatusOK, res)
	case errors.Is(err, service.ErrSpeedtestServerNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, service.ErrSpeedtestDuration):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, service.ErrSpeedtestBusy):
		c.Header("Retry-After", speedtestRetryAfter)
		c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
	case errors.Is(err, iperf.ErrBinaryNotFound):
		logger.Warning("speedtest:", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "speed test is unavailable on this panel"})
	default:
		// iperf3's own message can carry the node's address; keep it in the log.
		logger.Warningf("speedtest: node %d: %v", id, err)
		c.JSON(http.StatusBadGateway, gin.H{"error": "speed test failed"})
	}
}
