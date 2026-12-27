package router

import (
	"github.com/gin-gonic/gin"
	"github.com/lejianwen/rustdesk-api/v2/global"
	"github.com/lejianwen/rustdesk-api/v2/http/controller/web"
	"github.com/lejianwen/rustdesk-api/v2/http/middleware"
	"net/http"
)

func WebInit(g *gin.Engine) {
	i := &web.Index{}
	g.GET("/", i.Index)

	if global.Config.App.WebClient == 1 {
		// Shared by both routes below so a visitor who authenticates via
		// /webclient/?token=... or /webclient/?share_token=... is still
		// recognized on the follow-up GET of /webclient-config/index.js.
		wcAuth := middleware.WebclientAuth()

		// /webclient/?token=<access_token> carries a real, long-lived api
		// token in the URL - without this, that token would land in the
		// Referer header of any outbound request/subresource the page ever
		// makes, in addition to browser history and access logs.
		noReferrer := func(c *gin.Context) {
			c.Header("Referrer-Policy", "no-referrer")
			c.Next()
		}

		g.GET("/webclient-config/index.js", noReferrer, wcAuth, i.ConfigJs)
		// POST, not GET: it has a real side effect (session + token
		// revocation) and needs no prior auth (it must work for an already-
		// expired session too), so a plain GET would let a cross-site
		// <img src="/webclient-logout"> force-logout any visitor. Triggered
		// via fetch() by the "Logout" button ConfigJs injects for an
		// authenticated visitor.
		g.POST("/webclient-logout", noReferrer, i.WebclientLogout)

		// The Vue webclient. rustdesk-api-web's vite.config.js builds
		// webclient.html as a second entry alongside _admin's own
		// index.html into the same dist/ output, which Rustdesk-Server-
		// Installer's update.sh already copies wholesale into
		// resources/admin - so webclient.html and its static/ assets sit
		// right next to _admin's own. No server-side auth gate on the
		// page itself -
		// /webclient-config/index.js above is still the one gated
		// endpoint that actually hands out real connection config.
		g.StaticFS("/webclient/static", http.Dir(global.Config.Gin.ResourcesPath+"/admin/static"))
		g.GET("/webclient", func(c *gin.Context) {
			c.Redirect(http.StatusFound, "/webclient/")
		})
		g.GET("/webclient/", func(c *gin.Context) {
			c.Header("Cache-Control", "no-store")
			c.File(global.Config.Gin.ResourcesPath + "/admin/webclient.html")
		})

		// Phase 2's Flutter web engine (Chr0mX/rustdesk, flutter/build/web/
		// output), served for Engine.vue's VITE_ENGINE_BASE_URL=/webclient/engine/.
		// Rustdesk-Server-Installer's update.sh builds and populates this
		// automatically (see its build_flutter_engine).
		g.StaticFS("/webclient/engine", http.Dir(global.Config.Gin.ResourcesPath+"/admin/engine"))
	}
	g.StaticFS("/_admin", http.Dir(global.Config.Gin.ResourcesPath+"/admin"))
}
