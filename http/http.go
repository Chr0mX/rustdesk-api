package http

import (
	"github.com/gin-gonic/gin"
	"github.com/lejianwen/rustdesk-api/v2/global"
	"github.com/lejianwen/rustdesk-api/v2/http/middleware"
	"github.com/lejianwen/rustdesk-api/v2/http/router"
	"github.com/lejianwen/rustdesk-api/v2/service"
	"github.com/sirupsen/logrus"
	"net/http"
)

func ApiInit() {
	gin.SetMode(global.Config.Gin.Mode)
	g := gin.New()

	// Visitor addresses are resolved by middleware.ClientIP, which only believes
	// forwarding headers from gin.trust-proxy and can be changed at runtime from
	// the admin settings. gin's own proxy trust (everyone, by default) stays off.
	if err := g.SetTrustedProxies(nil); err != nil {
		panic(err)
	}
	g.TrustedPlatform = middleware.ClientIPHeader
	if err := global.ClientIP.Configure(global.Config.Gin.TrustProxy, global.Config.Gin.ClientIpHeader); err != nil {
		panic(err)
	}

	if global.Config.Gin.Mode == gin.ReleaseMode {
		//修改gin Recovery日志 输出为logger的输出点
		if global.Logger != nil {
			gin.DefaultErrorWriter = global.Logger.WriterLevel(logrus.ErrorLevel)
		}
	}
	g.NoRoute(func(c *gin.Context) {
		c.String(http.StatusNotFound, "404 not found")
	})
	service.AllService.SettingService.StartPruning()
	g.Use(middleware.ClientIP(), middleware.Logger(), middleware.Limiter(), gin.Recovery())
	router.WebInit(g)
	router.Init(g)
	router.ApiInit(g)
	Run(g, global.Config.Gin.ApiAddr)
}
