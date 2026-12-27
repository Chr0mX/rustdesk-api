package api

import (
	"encoding/json"
	"fmt"
	"github.com/gin-gonic/gin"
	"github.com/lejianwen/rustdesk-api/v2/global"
	"github.com/lejianwen/rustdesk-api/v2/http/request/api"
	"github.com/lejianwen/rustdesk-api/v2/http/response"
	apiResp "github.com/lejianwen/rustdesk-api/v2/http/response/api"
	"github.com/lejianwen/rustdesk-api/v2/model"
	"github.com/lejianwen/rustdesk-api/v2/service"
	"net/http"
)

type Login struct {
}

// Login 登录
// @Tags 登录
// @Summary 登录
// @Description 登录
// @Accept  json
// @Produce  json
// @Param body body api.LoginForm true "登录表单"
// @Success 200 {object} apiResp.LoginRes
// @Failure 500 {object} response.ErrorResponse
// @Router /login [post]
func (l *Login) Login(c *gin.Context) {
	if global.Config.App.DisablePwdLogin {
		response.Error(c, response.TranslateMsg(c, "PwdLoginDisabled"))
		return
	}

	// 检查登录限制
	loginLimiter := global.LoginLimiter
	clientIp := c.ClientIP()

	f := &api.LoginForm{}
	err := c.ShouldBindJSON(f)
	//fmt.Println(f)
	if err != nil {
		loginLimiter.RecordFailedAttempt(clientIp)
		global.Logger.Warn(fmt.Sprintf("Login Fail: %s %s %s", "ParamsError", c.RemoteIP(), c.ClientIP()))
		response.Error(c, response.TranslateMsg(c, "ParamsError")+err.Error())
		return
	}

	if f.Secret != "" {
		code := f.TfaCode
		if code == "" {
			code = f.VerificationCode
		}
		account := service.AllService.TfaService.Account(f.Secret)
		u, err := service.AllService.TfaService.Complete(f.Secret, code)
		if err != nil {
			loginLimiter.RecordFailedAttempt(clientIp)
			service.AllService.AlertService.LoginFailed(loginLimiter, attempt(c, f, account, "Two-factor code refused"))
			global.Logger.Warn(fmt.Sprintf("Login Fail: %s %s %s", err.Error(), c.RemoteIP(), clientIp))
			response.Error(c, response.TranslateMsg(c, err.Error()))
			return
		}
		if !service.AllService.UserService.CheckUserEnable(u) {
			response.Error(c, response.TranslateMsg(c, "UserDisabled"))
			return
		}
		l.finishLogin(c, u, f)
		return
	}

	errList := global.Validator.ValidStruct(c, f)
	if len(errList) > 0 {
		loginLimiter.RecordFailedAttempt(clientIp)
		global.Logger.Warn(fmt.Sprintf("Login Fail: %s %s %s", "ParamsError", c.RemoteIP(), c.ClientIP()))
		response.Error(c, errList[0])
		return
	}

	u := service.AllService.UserService.InfoByUsernamePassword(f.Username, f.Password)

	if u.Id == 0 {
		loginLimiter.RecordFailedAttempt(clientIp)
		service.AllService.AlertService.LoginFailed(loginLimiter, attempt(c, f, f.Username, "Wrong username or password"))
		global.Logger.Warn(fmt.Sprintf("Login Fail: %s %s %s", "UsernameOrPasswordError", c.RemoteIP(), c.ClientIP()))
		response.Error(c, response.TranslateMsg(c, "UsernameOrPasswordError"))
		return
	}

	if !service.AllService.UserService.CheckUserEnable(u) {
		response.Error(c, response.TranslateMsg(c, "UserDisabled"))
		return
	}

	if service.AllService.TfaService.Enabled(u) {
		challenge, err := service.AllService.TfaService.Challenge(u.Id)
		if err != nil {
			response.Error(c, response.TranslateMsg(c, "OperationFailed"))
			return
		}
		// The shape the RustDesk client shows its code prompt for.
		c.JSON(http.StatusOK, gin.H{
			"type":     "email_check",
			"tfa_type": "tfa_check",
			"secret":   challenge,
			"user":     (&apiResp.UserPayload{}).FromUser(u),
		})
		return
	}

	l.finishLogin(c, u, f)
}

// finishLogin issues a session once every factor has been checked.
func (l *Login) finishLogin(c *gin.Context, u *model.User, f *api.LoginForm) {
	//根据refer判断是webclient还是app
	ref := c.GetHeader("referer")
	if ref != "" {
		f.DeviceInfo.Type = model.LoginLogClientWeb
	}

	ut := service.AllService.UserService.Login(u, &model.LoginLog{
		UserId:   u.Id,
		Client:   f.DeviceInfo.Type,
		DeviceId: f.Id,
		Uuid:     f.Uuid,
		Ip:       c.ClientIP(),
		Type:     model.LoginLogTypeAccount,
		Platform: f.DeviceInfo.Os,
	})

	c.JSON(http.StatusOK, apiResp.LoginRes{
		AccessToken: ut.Token,
		Type:        "access_token",
		User:        *(&apiResp.UserPayload{}).FromUser(u),
	})
}

// LoginOptions
// @Tags 登录
// @Summary 登录选项
// @Description 登录选项
// @Accept  json
// @Produce  json
// @Success 200 {object} []string
// @Failure 500 {object} response.ErrorResponse
// @Router /login-options [get]
func (l *Login) LoginOptions(c *gin.Context) {
	ops := service.AllService.OauthService.GetOauthProviders()
	if global.Config.App.WebSso {
		ops = append(ops, model.OauthTypeWebauth)
	}
	var oidcItems []map[string]string
	for _, v := range ops {
		oidcItems = append(oidcItems, map[string]string{"name": v})
	}
	common, err := json.Marshal(oidcItems)
	if err != nil {
		response.Error(c, response.TranslateMsg(c, "SystemError")+err.Error())
		return
	}
	var res []string
	res = append(res, "common-oidc/"+string(common))
	for _, v := range ops {
		res = append(res, "oidc/"+v)
	}
	c.JSON(http.StatusOK, res)
}

// Logout
// @Tags 登录
// @Summary 登出
// @Description 登出
// @Accept  json
// @Produce  json
// @Success 200 {string} string
// @Failure 500 {object} response.ErrorResponse
// @Router /logout [post]
func (l *Login) Logout(c *gin.Context) {
	u := service.AllService.UserService.CurUser(c)
	token, ok := c.Get("token")
	if ok {
		service.AllService.UserService.Logout(u, token.(string))
	}
	c.JSON(http.StatusOK, nil)

}

// attempt describes a sign-in through the app or web client, for the alarm log.
func attempt(c *gin.Context, f *api.LoginForm, username, reason string) service.FailedLogin {
	a := service.FailedLogin{Ip: c.ClientIP(), Username: username, Reason: reason, Door: "RustDesk app", Device: f.DeviceInfo.Name}
	if c.GetHeader("referer") != "" {
		a.Door = "Web client"
	}
	if f.DeviceInfo.Os != "" {
		a.Device += " (" + f.DeviceInfo.Os + ")"
	}
	if f.Id != "" {
		a.Device += ", ID " + f.Id
	}
	return a
}
