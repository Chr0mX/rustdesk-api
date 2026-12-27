package my

import (
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lejianwen/rustdesk-api/v2/global"
	"github.com/lejianwen/rustdesk-api/v2/http/response"
	"github.com/lejianwen/rustdesk-api/v2/model"
	"github.com/lejianwen/rustdesk-api/v2/service"
)

// Security is the signed-in user's own two-factor and session settings.
type Security struct{}

type tfaForm struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

// passwordIsRight keeps a borrowed session from changing how sign-in works.
func passwordIsRight(u *model.User, password string) bool {
	return password != "" && service.AllService.UserService.InfoByUsernamePassword(u.Username, password).Id == u.Id
}

// TfaStatus reports whether two-factor sign-in is on.
func (ct *Security) TfaStatus(c *gin.Context) {
	u := service.AllService.UserService.CurUser(c)
	response.Success(c, gin.H{
		"enabled":       service.AllService.TfaService.Enabled(u),
		"recovery_left": service.AllService.TfaService.RecoveryLeft(u),
	})
}

// TfaSetup proposes a secret for an authenticator app.
func (ct *Security) TfaSetup(c *gin.Context) {
	u := service.AllService.UserService.CurUser(c)
	f := &tfaForm{}
	if err := c.ShouldBindJSON(f); err != nil || !passwordIsRight(u, f.Password) {
		response.Fail(c, 101, response.TranslateMsg(c, "PasswordWrong"))
		return
	}
	if service.AllService.TfaService.Enabled(u) {
		response.Fail(c, 101, response.TranslateMsg(c, "OperationFailed"))
		return
	}
	issuer := global.Config.Admin.Title
	if issuer == "" {
		issuer = "RustDesk"
	}
	secret, uri, err := service.AllService.TfaService.Setup(u, issuer)
	if err != nil {
		response.Fail(c, 101, response.TranslateMsg(c, "OperationFailed"))
		return
	}
	response.Success(c, gin.H{"secret": secret, "uri": uri})
}

// TfaEnable turns it on once the app has produced a matching code.
func (ct *Security) TfaEnable(c *gin.Context) {
	u := service.AllService.UserService.CurUser(c)
	f := &tfaForm{}
	if err := c.ShouldBindJSON(f); err != nil {
		response.Fail(c, 101, response.TranslateMsg(c, "ParamsError")+err.Error())
		return
	}
	codes, err := service.AllService.TfaService.Enable(u, f.Code)
	if err != nil {
		response.Fail(c, 101, response.TranslateMsg(c, err.Error()))
		return
	}
	service.AllService.AlertService.Emit(service.EventSecurity, "2fa-on|"+u.Username,
		"Two-factor sign-in turned on", "User "+u.Username+" from "+c.ClientIP())
	response.Success(c, gin.H{"recovery_codes": codes})
}

// TfaDisable needs both the password and a current code or recovery code.
func (ct *Security) TfaDisable(c *gin.Context) {
	u := service.AllService.UserService.CurUser(c)
	f := &tfaForm{}
	if err := c.ShouldBindJSON(f); err != nil || !passwordIsRight(u, f.Password) {
		response.Fail(c, 101, response.TranslateMsg(c, "PasswordWrong"))
		return
	}
	if err := service.AllService.TfaService.Check(u, f.Code); err != nil {
		response.Fail(c, 101, response.TranslateMsg(c, err.Error()))
		return
	}
	if err := service.AllService.TfaService.Disable(u.Id); err != nil {
		response.Fail(c, 101, response.TranslateMsg(c, "OperationFailed"))
		return
	}
	service.AllService.AlertService.Emit(service.EventSecurity, "2fa-off|"+u.Username,
		"Two-factor sign-in turned off", "User "+u.Username+" from "+c.ClientIP())
	response.Success(c, nil)
}

// Sessions lists where this account is signed in. Tokens are not sent out.
func (ct *Security) Sessions(c *gin.Context) {
	u := service.AllService.UserService.CurUser(c)
	current := c.GetString("token")
	sessions := []gin.H{}
	for _, s := range service.AllService.UserService.ActiveSessions(u.Id, time.Now().Unix()) {
		sessions = append(sessions, gin.H{
			"id":         s.Token.Id,
			"current":    s.Token.Token == current,
			"client":     s.Log.Client,
			"platform":   s.Log.Platform,
			"ip":         s.Log.Ip,
			"device_id":  s.Token.DeviceId,
			"created_at": s.Token.CreatedAt,
			"expired_at": s.Token.ExpiredAt,
		})
	}
	response.Success(c, gin.H{"list": sessions})
}

// RevokeSession signs one other session out. {"id": 0} signs out all others.
func (ct *Security) RevokeSession(c *gin.Context) {
	u := service.AllService.UserService.CurUser(c)
	f := &struct {
		Id uint `json:"id"`
	}{}
	if err := c.ShouldBindJSON(f); err != nil {
		response.Fail(c, 101, response.TranslateMsg(c, "ParamsError")+err.Error())
		return
	}
	current := c.GetString("token")
	for _, s := range service.AllService.UserService.ActiveSessions(u.Id, time.Now().Unix()) {
		if s.Token.Token == current || (f.Id != 0 && s.Token.Id != f.Id) {
			continue
		}
		if err := service.AllService.UserService.Logout(u, s.Token.Token); err != nil {
			response.Fail(c, 101, response.TranslateMsg(c, "OperationFailed"))
			return
		}
	}
	response.Success(c, nil)
}
