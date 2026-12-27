package middleware

import (
	"github.com/gin-gonic/gin"
	"github.com/lejianwen/rustdesk-api/v2/http/response"
	"github.com/lejianwen/rustdesk-api/v2/service"
	"net/http"
	"strings"
)

// BackendUserAuth 后台权限验证中间件
func BackendUserAuth() gin.HandlerFunc {
	return func(c *gin.Context) {

		//测试先关闭
		token := c.GetHeader("api-token")
		if bearer := strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer "); token == "" && strings.HasPrefix(bearer, service.ApiTokenPrefix) {
			token = bearer
		}
		if strings.HasPrefix(token, service.ApiTokenPrefix) {
			apiTokenAuth(c, token)
			return
		}
		if token == "" {
			response.Fail(c, 403, response.TranslateMsg(c, "NeedLogin"))
			c.Abort()
			return
		}
		user, ut := service.AllService.UserService.InfoByAccessToken(token)
		if user.Id == 0 {
			response.Fail(c, 403, response.TranslateMsg(c, "NeedLogin"))
			c.Abort()
			return
		}

		if !service.AllService.UserService.CheckUserEnable(user) {
			c.JSON(401, gin.H{
				"error": "Unauthorized",
			})
			c.Abort()
			return
		}

		c.Set("curUser", user)
		c.Set("token", token)
		//如果时间小于1天,token自动续期
		service.AllService.UserService.AutoRefreshAccessToken(ut)

		c.Next()
	}
}

// apiTokenReadable is everything a script token may read. Anything not listed,
// and anything that writes, needs a real sign-in.
var apiTokenReadable = map[string]bool{
	"/api/admin/overview":          true,
	"/api/admin/peer/list":         true,
	"/api/admin/peer/detail/:id":   true,
	"/api/admin/device_group/list": true,
	"/api/admin/group/list":        true,
	"/api/admin/user/list":         true,
	"/api/admin/login_log/list":    true,
	"/api/admin/audit_conn/list":   true,
	"/api/admin/audit_file/list":   true,
	"/api/admin/audit_alarm/list":  true,
}

func apiTokenAuth(c *gin.Context, token string) {
	t := service.AllService.ApiTokenService.Verify(token)
	if t == nil {
		response.Fail(c, 403, response.TranslateMsg(c, "NeedLogin"))
		c.Abort()
		return
	}
	// The token acts for the admin who made it, while they remain one.
	u := service.AllService.UserService.InfoById(t.UserId)
	if u.Id == 0 || !service.AllService.UserService.CheckUserEnable(u) || !service.AllService.UserService.IsAdmin(u) ||
		c.Request.Method != http.MethodGet || !apiTokenReadable[c.FullPath()] {
		response.Fail(c, 403, response.TranslateMsg(c, "NoAccess"))
		c.Abort()
		return
	}
	c.Set("curUser", u)
	c.Next()
}
