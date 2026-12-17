package controller

import (
	"github.com/gin-gonic/gin"

	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

type SpeedtestController struct {
	speedtestService *service.SpeedtestService
	xrayService      service.XrayService
}

func NewSpeedtestController(g *gin.RouterGroup) *SpeedtestController {
	a := &SpeedtestController{
		speedtestService: service.NewSpeedtestService(),
	}
	a.initRouter(g)
	return a
}

func (a *SpeedtestController) initRouter(g *gin.RouterGroup) {
	group := g.Group("/speedtest")
	group.GET("/status", a.getStatus)
	group.POST("/configure", a.configure)
}

func (a *SpeedtestController) getStatus(c *gin.Context) {
	status, err := a.speedtestService.GetSpeedtestStatus(c.Request.Host)
	if err != nil {
		jsonMsg(c, "Failed to read speedtest status", err)
		return
	}
	jsonObj(c, status, nil)
}

func (a *SpeedtestController) configure(c *gin.Context) {
	status, err := a.speedtestService.AutoConfigureSpeedtest(c.Request.Host)
	if err != nil {
		jsonMsg(c, "Failed to configure speedtest", err)
		return
	}
	_ = a.xrayService.RestartXray(false)
	jsonMsgObj(c, "Speedtest configured", status, nil)
}
