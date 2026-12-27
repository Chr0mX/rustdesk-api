package api

import (
	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	request "github.com/lejianwen/rustdesk-api/v2/http/request/api"
	"github.com/lejianwen/rustdesk-api/v2/http/response"
	"github.com/lejianwen/rustdesk-api/v2/model"
	"github.com/lejianwen/rustdesk-api/v2/service"
	"strconv"
	"time"
)

type Audit struct {
}

// AuditConn
// @Tags 审计
// @Summary 审计连接
// @Description 审计连接
// @Accept  json
// @Produce  json
// @Param body body request.AuditConnForm true "审计连接"
// @Success 200 {string} string ""
// @Failure 500 {object} response.Response
// @Router /audit/conn [post]
func (a *Audit) AuditConn(c *gin.Context) {
	af := &request.AuditConnForm{}
	err := c.ShouldBindBodyWith(af, binding.JSON)
	if err != nil {
		response.Error(c, response.TranslateMsg(c, "ParamsError")+err.Error())
		return
	}
	/*ttt := &gin.H{}
	c.ShouldBindBodyWith(ttt, binding.JSON)
	fmt.Println(ttt)*/
	ac := af.ToAuditConn()
	if af.Action == model.AuditActionNew {
		service.AllService.AuditService.CreateAuditConn(ac)
	} else if af.Action == model.AuditActionClose {
		ex := service.AllService.AuditService.InfoByPeerIdAndConnId(af.Id, af.ConnId)
		if ex.Id != 0 {
			ex.CloseTime = time.Now().Unix()
			service.AllService.AuditService.UpdateAuditConn(ex)
		}
	} else if af.Action == "" {
		ex := service.AllService.AuditService.InfoByPeerIdAndConnId(af.Id, af.ConnId)
		if ex.Id != 0 {
			up := &model.AuditConn{
				IdModel:   model.IdModel{Id: ex.Id},
				FromPeer:  ac.FromPeer,
				FromName:  ac.FromName,
				SessionId: ac.SessionId,
				Type:      ac.Type,
			}
			service.AllService.AuditService.UpdateAuditConn(up)
			if ac.FromPeer != "" {
				service.AllService.AlertService.Emit(service.EventConnection, ex.PeerId+"|"+ac.FromPeer,
					"Someone connected to a device", ac.FromName+" ("+ac.FromPeer+") connected to device "+ex.PeerId)
			}
		}
	}
	response.Success(c, "")
}

// AuditFile
// @Tags 审计
// @Summary 审计文件
// @Description 审计文件
// @Accept  json
// @Produce  json
// @Param body body request.AuditFileForm true "审计文件"
// @Success 200 {string} string ""
// @Failure 500 {object} response.Response
// @Router /audit/file [post]
func (a *Audit) AuditFile(c *gin.Context) {
	aff := &request.AuditFileForm{}
	err := c.ShouldBindBodyWith(aff, binding.JSON)
	if err != nil {
		response.Error(c, response.TranslateMsg(c, "ParamsError")+err.Error())
		return
	}
	//ttt := &gin.H{}
	//c.ShouldBindBodyWith(ttt, binding.JSON)
	//fmt.Println(ttt)
	af := aff.ToAuditFile()
	service.AllService.AuditService.CreateAuditFile(af)
	response.Success(c, "")
}

// alarmTypes names the client's AlarmAuditType values.
var alarmTypes = map[int]string{
	0: "ip_blocked", 1: "thirty_attempts", 2: "six_attempts", 6: "ipv6_attempts",
	7: "terminal_backoff", 8: "terminal_concurrency", 9: "session_scope", 10: "id_blocked",
}

// AuditAlarm records a connection a device refused.
// @Tags 审计
// @Summary 审计告警
// @Accept  json
// @Produce  json
// @Success 200 {string} string ""
// @Router /audit/alarm [post]
func (a *Audit) AuditAlarm(c *gin.Context) {
	f := &struct {
		Id   string `json:"id"`
		Typ  int    `json:"typ"`
		Info string `json:"info"`
	}{}
	if err := c.ShouldBindJSON(f); err != nil || f.Id == "" || len(f.Id) > 64 {
		response.Success(c, "")
		return
	}
	typ, ok := alarmTypes[f.Typ]
	if !ok {
		typ = strconv.Itoa(f.Typ)
	}
	service.AllService.AlertService.Record(
		&model.Alarm{Source: model.AlarmFromDevice, Typ: typ, PeerId: f.Id, Ip: c.ClientIP(), Info: f.Info},
		service.EventDeviceAlarm, "A device reported a blocked connection", "Device "+f.Id+": "+typ+" "+f.Info)
	response.Success(c, "")
}
