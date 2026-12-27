package admin

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lejianwen/rustdesk-api/v2/http/response"
	"github.com/lejianwen/rustdesk-api/v2/model"
	"github.com/lejianwen/rustdesk-api/v2/service"
	"gorm.io/gorm"
)

// Insight serves the overview, alarms, device control, alerts, log retention
// and API tokens.
type Insight struct{}

func fail(c *gin.Context, detail string) {
	response.Fail(c, 101, response.TranslateMsg(c, "ParamsError")+detail)
}

func (co *Insight) Overview(c *gin.Context) {
	now := time.Now()
	day := now.Add(-24 * time.Hour)
	count := func(m any, where ...any) (n int64) {
		tx := service.DB.Model(m)
		if len(where) > 0 {
			tx = tx.Where(where[0], where[1:]...)
		}
		tx.Count(&n)
		return
	}

	var open []model.AuditConn
	service.DB.Where("close_time = 0").Order("id desc").Limit(200).Find(&open)
	live := 0
	for _, a := range open {
		if service.AllService.DeviceService.IsLive(a.PeerId, a.ConnId) {
			live++
		}
	}

	var versions []struct {
		Version string `json:"version"`
		Count   int64  `json:"count"`
	}
	service.DB.Model(&model.Peer{}).Select("version, count(*) as count").Group("version").Scan(&versions)
	sort.Slice(versions, func(i, j int) bool { return versions[i].Count > versions[j].Count })

	var signins []model.LoginLog
	service.DB.Order("id desc").Limit(8).Find(&signins)
	var alarms []model.Alarm
	service.DB.Order("id desc").Limit(8).Find(&alarms)

	response.Success(c, gin.H{
		"devices_total":      count(&model.Peer{}),
		"devices_online":     count(&model.Peer{}, "last_online_time > ?", now.Unix()-60),
		"users":              count(&model.User{}),
		"live_connections":   live,
		"alarms_24h":         count(&model.Alarm{}, "created_at > ?", day),
		"failed_signins_24h": count(&model.Alarm{}, "source = ? and typ like ? and created_at > ?", model.AlarmFromServer, "login_%", day),
		"recent_signins":     signins,
		"recent_alarms":      alarms,
		"versions":           versions,
		"server_version":     service.AllService.AppService.GetAppVersion(),
	})
}

func (co *Insight) Alarms(c *gin.Context) {
	q := &struct {
		Page     uint   `form:"page"`
		PageSize uint   `form:"page_size"`
		Source   string `form:"source"`
		PeerId   string `form:"peer_id"`
	}{}
	if err := c.ShouldBindQuery(q); err != nil {
		fail(c, err.Error())
		return
	}
	res := &model.AlarmList{}
	res.Page, res.PageSize = int64(q.Page), int64(q.PageSize)
	filter := func(tx *gorm.DB) *gorm.DB {
		if q.Source != "" {
			tx = tx.Where("source = ?", q.Source)
		}
		if q.PeerId != "" {
			tx = tx.Where("peer_id like ?", "%"+q.PeerId+"%")
		}
		return tx
	}
	filter(service.DB.Model(&model.Alarm{})).Count(&res.Total)
	filter(service.DB.Order("id desc")).Scopes(service.Paginate(q.Page, q.PageSize)).Find(&res.Alarms)
	response.Success(c, res)
}

func (co *Insight) DeleteAlarms(c *gin.Context) {
	f := &struct {
		Ids []uint `json:"ids"`
	}{}
	if err := c.ShouldBindJSON(f); err != nil || len(f.Ids) == 0 {
		fail(c, "ids")
		return
	}
	if err := service.DB.Where("id in ?", f.Ids).Delete(&model.Alarm{}).Error; err != nil {
		fail(c, err.Error())
		return
	}
	response.Success(c, nil)
}

// Disconnect asks the device to end a session at its next heartbeat.
func (co *Insight) Disconnect(c *gin.Context) {
	f := &struct {
		Id uint `json:"id"`
	}{}
	if err := c.ShouldBindJSON(f); err != nil {
		fail(c, err.Error())
		return
	}
	a := service.AllService.AuditService.ConnInfoById(f.Id)
	if a.Id == 0 || a.CloseTime != 0 || !service.AllService.DeviceService.IsLive(a.PeerId, a.ConnId) {
		response.Fail(c, 101, response.TranslateMsg(c, "OperationFailed")+"that session is no longer open")
		return
	}
	service.AllService.DeviceService.Disconnect(a.PeerId, a.ConnId)
	response.Success(c, nil)
}

func (co *Insight) Policy(c *gin.Context) {
	response.Success(c, gin.H{
		"policy":  service.AllService.DeviceService.Policy(),
		"choices": service.PolicyOptions,
	})
}

func (co *Insight) SavePolicy(c *gin.Context) {
	f := &struct {
		Options map[string]string `json:"options"`
	}{}
	if err := c.ShouldBindJSON(f); err != nil {
		fail(c, err.Error())
		return
	}
	p, err := service.AllService.DeviceService.SavePolicy(f.Options)
	if err != nil {
		fail(c, err.Error())
		return
	}
	response.Success(c, gin.H{"policy": p})
}

// mask keeps a credential recognisable without sending it back.
func maskURL(s string) string {
	u, err := url.Parse(s)
	if s == "" || err != nil || u.Host == "" {
		return maskToken(s)
	}
	return u.Scheme + "://" + u.Host + "/…" + tail(s)
}

func maskToken(s string) string {
	if s == "" {
		return ""
	}
	return "…" + tail(s)
}

func tail(s string) string {
	if len(s) <= 8 {
		return ""
	}
	return s[len(s)-4:]
}

func (co *Insight) Alerts(c *gin.Context) {
	st := service.AllService.AlertService.Settings()
	hasPassword := st.Email.Password != ""
	st.Email.Password = ""
	for i := range st.Webhooks {
		st.Webhooks[i].SecretURL = maskURL(st.Webhooks[i].SecretURL)
		st.Webhooks[i].BotToken = maskToken(st.Webhooks[i].BotToken)
	}
	response.Success(c, gin.H{
		"settings": st, "has_password": hasPassword,
		"events": service.AlertEvents, "types": service.WebhookTypes,
	})
}

// alertForm reads settings from the request, putting back any credential that
// came back masked or blank.
func alertForm(c *gin.Context) (service.AlertSettings, error) {
	st := service.AlertSettings{}
	if err := c.ShouldBindJSON(&st); err != nil {
		return st, err
	}
	old := service.AllService.AlertService.Settings()
	if st.Email.Password == "" && st.Email.Username != "" && st.Email.Host == old.Email.Host {
		st.Email.Password = old.Email.Password
	}
	if st.Email.Enabled && (st.Email.Host == "" || st.Email.From == "" || st.Email.To == "" || st.Email.Port < 1 || st.Email.Port > 65535) {
		return st, errors.New("email needs a server, port, sender and recipient")
	}
	if st.ConnectionRepeat < 0 || st.ConnectionRepeat > service.MaxRepeatMinutes {
		return st, errors.New("the repeat time must be between 0 and 1440 minutes")
	}
	before := map[string]service.Webhook{}
	for _, w := range old.Webhooks {
		before[w.Id] = w
	}
	for i := range st.Webhooks {
		w := &st.Webhooks[i]
		if prev, ok := before[w.Id]; ok && w.Id != "" {
			if w.SecretURL == "" || w.SecretURL == maskURL(prev.SecretURL) {
				w.SecretURL = prev.SecretURL
			}
			if w.BotToken == "" || w.BotToken == maskToken(prev.BotToken) {
				w.BotToken = prev.BotToken
			}
		} else {
			b := make([]byte, 6)
			if _, err := rand.Read(b); err != nil {
				return st, err
			}
			w.Id = hex.EncodeToString(b)
		}
		known := false
		for _, t := range service.WebhookTypes {
			known = known || t == w.Type
		}
		if !known {
			return st, errors.New("unknown webhook type")
		}
		if w.Type == "telegram" {
			if w.Enabled && (w.BotToken == "" || w.ChatId == "" || strings.ContainsAny(w.BotToken, "/?# …")) {
				return st, errors.New("Telegram needs a bot token and a chat id")
			}
		} else if w.Enabled {
			u, err := url.Parse(w.SecretURL)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || strings.Contains(w.SecretURL, "…") {
				return st, errors.New(w.Type + " needs a full web address")
			}
		}
	}
	return st, nil
}

func (co *Insight) SaveAlerts(c *gin.Context) {
	st, err := alertForm(c)
	if err != nil {
		fail(c, err.Error())
		return
	}
	if err := service.AllService.SettingService.Save(service.AlertSettingName, st); err != nil {
		fail(c, err.Error())
		return
	}
	response.Success(c, nil)
}

// TestAlerts sends a sample with the settings on screen, saved or not.
func (co *Insight) TestAlerts(c *gin.Context) {
	st, err := alertForm(c)
	if err != nil {
		fail(c, err.Error())
		return
	}
	response.Success(c, gin.H{"failed": service.AllService.AlertService.Test(st)})
}

func (co *Insight) Retention(c *gin.Context) {
	response.Success(c, service.AllService.SettingService.Retention())
}

func (co *Insight) SaveRetention(c *gin.Context) {
	f := service.Retention{}
	if err := c.ShouldBindJSON(&f); err != nil || f.Days < 0 || f.Days > 3650 {
		fail(c, "days must be between 0 and 3650")
		return
	}
	if err := service.AllService.SettingService.Save(service.RetentionSettingName, f); err != nil {
		fail(c, err.Error())
		return
	}
	response.Success(c, gin.H{"removed": service.AllService.SettingService.Prune(time.Now())})
}

func (co *Insight) Tokens(c *gin.Context) {
	response.Success(c, gin.H{"list": service.AllService.ApiTokenService.List()})
}

func (co *Insight) CreateToken(c *gin.Context) {
	f := &struct {
		Name string `json:"name"`
		Days int    `json:"days"`
	}{}
	if err := c.ShouldBindJSON(f); err != nil || strings.TrimSpace(f.Name) == "" || len(f.Name) > 64 || f.Days < 0 || f.Days > 3650 {
		fail(c, "give the token a name")
		return
	}
	u := service.AllService.UserService.CurUser(c)
	plain, row, err := service.AllService.ApiTokenService.Create(strings.TrimSpace(f.Name), u.Id, f.Days)
	if err != nil {
		fail(c, err.Error())
		return
	}
	expires := "Never"
	if row.ExpiresAt > 0 {
		expires = time.Unix(row.ExpiresAt, 0).Format("2 Jan 2006")
	}
	service.AllService.AlertService.SecurityChange("token|"+row.Name, "An API token was created", "/settings/tokens",
		u.Username, c.ClientIP(), map[string]string{"token": row.Name, "expires": expires})
	response.Success(c, gin.H{"token": plain})
}

func (co *Insight) DeleteToken(c *gin.Context) {
	f := &struct {
		Id uint `json:"id"`
	}{}
	if err := c.ShouldBindJSON(f); err != nil || f.Id == 0 {
		fail(c, "id")
		return
	}
	if err := service.AllService.ApiTokenService.Delete(f.Id); err != nil {
		fail(c, err.Error())
		return
	}
	response.Success(c, nil)
}

func (co *Insight) Layouts(c *gin.Context) {
	defaults := map[string]service.Layout{}
	for _, kind := range service.AlertEvents {
		defaults[kind] = service.DefaultLayout(kind)
	}
	response.Success(c, gin.H{
		"events": service.AlertEvents, "details": service.AlertDetails,
		"layouts": service.AllService.AlertService.Layouts(), "defaults": defaults,
	})
}

// layoutForm reads {event, layout} and checks both.
func layoutForm(c *gin.Context) (string, service.Layout, error) {
	f := struct {
		Event  string         `json:"event"`
		Layout service.Layout `json:"layout"`
	}{}
	if err := c.ShouldBindJSON(&f); err != nil {
		return "", f.Layout, err
	}
	if _, known := service.AlertDetails[f.Event]; !known {
		return "", f.Layout, errors.New("unknown alert type")
	}
	return f.Event, f.Layout, f.Layout.Validate()
}

func (co *Insight) SaveLayout(c *gin.Context) {
	kind, l, err := layoutForm(c)
	if err == nil {
		err = service.AllService.AlertService.SaveLayout(kind, &l)
	}
	if err != nil {
		fail(c, err.Error())
		return
	}
	response.Success(c, nil)
}

func (co *Insight) ResetLayout(c *gin.Context) {
	f := struct {
		Event string `json:"event"`
	}{}
	if err := c.ShouldBindJSON(&f); err != nil {
		fail(c, err.Error())
		return
	}
	if _, known := service.AlertDetails[f.Event]; !known {
		fail(c, "unknown alert type")
		return
	}
	if err := service.AllService.AlertService.SaveLayout(f.Event, nil); err != nil {
		fail(c, err.Error())
		return
	}
	response.Success(c, nil)
}

// PreviewLayout words a made-up event with the layout on screen.
func (co *Insight) PreviewLayout(c *gin.Context) {
	kind, l, err := layoutForm(c)
	if err != nil {
		fail(c, err.Error())
		return
	}
	response.Success(c, service.Sample(kind, l))
}

// TestLayout sends that same sample to the saved destinations.
func (co *Insight) TestLayout(c *gin.Context) {
	kind, l, err := layoutForm(c)
	if err != nil {
		fail(c, err.Error())
		return
	}
	st := service.AllService.AlertService.Settings()
	enabled := st.Email.Enabled
	for _, w := range st.Webhooks {
		enabled = enabled || w.Enabled
	}
	if !enabled {
		fail(c, "add and save a destination on the Alerts page first")
		return
	}
	response.Success(c, gin.H{"failed": service.AllService.AlertService.TestAlert(st, service.Sample(kind, l))})
}
