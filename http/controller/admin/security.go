package admin

import (
	"fmt"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/lejianwen/rustdesk-api/v2/global"
	"github.com/lejianwen/rustdesk-api/v2/http/request/admin"
	"github.com/lejianwen/rustdesk-api/v2/http/response"
	"github.com/lejianwen/rustdesk-api/v2/utils"
)

// SecurityConfig returns the proxy/ban settings and what the server sees for
// this very request, so the admin can check the settings against reality.
// @Tags ADMIN
// @Summary 安全设置
// @Accept  json
// @Produce  json
// @Success 200 {object} response.Response
// @Router /admin/config/security [get]
// @Security token
func (co *Config) SecurityConfig(c *gin.Context) {
	header := global.Config.Gin.ClientIpHeader
	if header == "" {
		header = utils.HeaderForwardedFor
	}
	response.Success(c, gin.H{
		"trust_proxy":      global.Config.Gin.TrustProxy,
		"client_ip_header": header,
		"ban_threshold":    global.Config.App.BanThreshold,
		"connection_ip":    c.RemoteIP(),
		"client_ip":        c.ClientIP(),
		"forwarded_for":    strings.Join(c.Request.Header.Values(utils.HeaderForwardedFor), ", "),
		"cloudflare_ip":    c.GetHeader(utils.HeaderCloudflareIP),
	})
}

// banWouldHitProxy explains why banning with these settings would block a proxy
// (and so everyone behind it) instead of a visitor. Empty means it would not.
func banWouldHitProxy(c *gin.Context, r *utils.ClientIPResolver) string {
	peer := c.RemoteIP()
	seen := r.Resolve(peer, c.Request.Header)
	cf := strings.TrimSpace(c.GetHeader(utils.HeaderCloudflareIP))
	forwarded := cf != "" || c.GetHeader(utils.HeaderForwardedFor) != "" || c.GetHeader("X-Real-IP") != ""

	switch {
	case forwarded && !r.IsTrusted(peer):
		return fmt.Sprintf("this request came through %s, which is not a trusted proxy; add it first or banning would block the proxy", peer)
	case r.IsTrusted(peer) && seen == peer:
		return fmt.Sprintf("the proxy %s did not pass on a visitor address, so banning would block the proxy", peer)
	case cf != "" && seen != cf:
		return fmt.Sprintf("this request came through Cloudflare but the visitor address resolves to %s; choose %s or banning would block Cloudflare", seen, utils.HeaderCloudflareIP)
	}
	return ""
}

// UpdateSecurityConfig applies the settings immediately and saves them.
// @Tags ADMIN
// @Summary 修改安全设置
// @Accept  json
// @Produce  json
// @Param body body admin.SecurityConfigForm true "安全设置"
// @Success 200 {object} response.Response
// @Router /admin/config/security [post]
// @Security token
func (co *Config) UpdateSecurityConfig(c *gin.Context) {
	f := &admin.SecurityConfigForm{}
	if err := c.ShouldBindJSON(f); err != nil {
		response.Fail(c, 101, response.TranslateMsg(c, "ParamsError")+err.Error())
		return
	}
	trustProxy := strings.ReplaceAll(f.TrustProxy, " ", "")

	candidate := &utils.ClientIPResolver{}
	if err := candidate.Configure(trustProxy, f.ClientIpHeader); err != nil {
		response.Fail(c, 101, response.TranslateMsg(c, "ParamsError")+err.Error())
		return
	}
	if f.BanThreshold != 0 && (f.BanThreshold < 3 || f.BanThreshold > 1000) {
		response.Fail(c, 101, response.TranslateMsg(c, "ParamsError")+"ban threshold must be 0 (off) or between 3 and 1000")
		return
	}
	if f.BanThreshold > 0 {
		if reason := banWouldHitProxy(c, candidate); reason != "" {
			response.Fail(c, 101, response.TranslateMsg(c, "OperationFailed")+reason)
			return
		}
	}

	if err := global.ClientIP.Configure(trustProxy, f.ClientIpHeader); err != nil {
		response.Fail(c, 101, response.TranslateMsg(c, "ParamsError")+err.Error())
		return
	}
	global.LoginLimiter.SetBanThreshold(f.BanThreshold)
	global.Config.Gin.TrustProxy = trustProxy
	global.Config.Gin.ClientIpHeader = f.ClientIpHeader
	global.Config.App.BanThreshold = f.BanThreshold
	global.Viper.Set("gin.trust-proxy", trustProxy)
	global.Viper.Set("gin.client-ip-header", f.ClientIpHeader)
	global.Viper.Set("app.ban-threshold", f.BanThreshold)
	if err := global.Viper.WriteConfig(); err != nil {
		response.Fail(c, 101, response.TranslateMsg(c, "OperationFailed")+err.Error())
		return
	}

	response.Success(c, nil)
}
