package service

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lejianwen/rustdesk-api/v2/model"
)

// The events an admin can subscribe to.
const (
	EventDeviceAlarm = "device_alarm"
	EventLoginFailed = "login_failed"
	EventLoginBanned = "login_banned"
	EventSignIn      = "new_signin"
	EventNewDevice   = "new_device"
	EventSecurity    = "security_change"
	EventConnection  = "connection_started"
)

var AlertEvents = []string{EventDeviceAlarm, EventLoginFailed, EventLoginBanned, EventSignIn, EventNewDevice, EventSecurity, EventConnection}

var WebhookTypes = []string{"discord", "slack", "telegram", "ntfy", "generic"}

type EmailSettings struct {
	Enabled  bool   `json:"enabled"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
	From     string `json:"from"`
	To       string `json:"to"`
}

// Webhook is one destination. The URL and bot token are credentials.
type Webhook struct {
	Id        string `json:"id"`
	Type      string `json:"type"`
	Enabled   bool   `json:"enabled"`
	SecretURL string `json:"secret_url"`
	BotToken  string `json:"bot_token"`
	ChatId    string `json:"chat_id"`
}

type AlertSettings struct {
	Events   []string      `json:"events"`
	Email    EmailSettings `json:"email"`
	Webhooks []Webhook     `json:"webhooks"`
	// For this long another connection like one just reported stays quiet.
	// 0 alerts every time.
	ConnectionRepeat int `json:"connection_repeat_minutes"`
}

// MaxRepeatMinutes is the longest a connection can be held as a repeat.
const MaxRepeatMinutes = 24 * 60

const AlertSettingName = "alerts"

// How serious an alert is. It sets the colour and urgency.
const (
	LevelInfo     = "info"
	LevelWarning  = "warning"
	LevelCritical = "critical"
)

type AlertField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Alert is one message, before it is laid out for a destination.
type Alert struct {
	Kind   string
	Level  string
	Title  string
	Fields []AlertField
	Page   string // console page it points to, such as "/auditConn"
	Link   string
	At     time.Time
}

// Add appends a detail, leaving out empty ones. Much of this text comes from
// devices and visitors, so each value is kept to one short line.
func (a *Alert) Add(name, value string) {
	if value = clean(value); value != "" {
		a.Fields = append(a.Fields, AlertField{Name: name, Value: value})
	}
}

type AlertService struct {
	mu     sync.Mutex
	queue  chan Alert
	seen   map[string]time.Time
	sent   map[string][]time.Time // by kind
	alarms map[string][]time.Time // by who reported

	// TelegramBase is overridden in tests.
	TelegramBase string
}

const (
	alertRepeatAfter = 10 * time.Minute
	alertsPerWindow  = 30 // of each kind, so a flood of one cannot hide another
	alarmsPerWindow  = 60 // stored for one sender
)

// clean keeps outside text on one short line.
func clean(s string) string {
	return truncate(strings.Join(strings.Fields(s), " "), 200)
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func (s *AlertService) Settings() AlertSettings {
	st := AlertSettings{}
	AllService.SettingService.Load(AlertSettingName, &st)
	return st
}

// Emit sends an alert in the background if the event is subscribed. build is
// only called then. Repeats of the same key are held back for a while (for
// connections, as long as the settings say), and so is a flood.
func (s *AlertService) Emit(kind, key string, build func(*Alert)) {
	st := s.Settings()
	subscribed := false
	for _, e := range st.Events {
		subscribed = subscribed || e == kind
	}
	if !subscribed {
		return
	}
	repeatAfter := alertRepeatAfter
	if kind == EventConnection {
		repeatAfter = time.Duration(st.ConnectionRepeat) * time.Minute
	}
	now := time.Now()
	a := Alert{Kind: kind, Level: LevelInfo, At: now}
	build(&a)
	a.Title = clean(a.Title)
	a.Link = consoleLink(a.Page)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.queue == nil {
		s.queue = make(chan Alert, 100)
		s.seen = map[string]time.Time{}
		s.sent = map[string][]time.Time{}
		go s.run(s.queue)
	}
	// seen holds when each was last sent, so a changed setting applies at once.
	for k, at := range s.seen {
		if now.Sub(at) > MaxRepeatMinutes*time.Minute {
			delete(s.seen, k)
		}
	}
	if at, ok := s.seen[kind+"|"+key]; ok && now.Sub(at) < repeatAfter {
		return
	}
	s.sent[kind] = since(s.sent[kind], now)
	if len(s.sent[kind]) >= alertsPerWindow {
		Logger.Warn("Alert dropped, too many of its kind in the last ten minutes: ", a.Title)
		return
	}
	select {
	case s.queue <- a:
		s.seen[kind+"|"+key] = now
		s.sent[kind] = append(s.sent[kind], now)
	default:
		Logger.Warn("Alert dropped, the queue is full: ", a.Title)
	}
}

// since keeps the times that still fall inside the window.
func since(times []time.Time, now time.Time) []time.Time {
	recent := times[:0]
	for _, at := range times {
		if now.Sub(at) <= alertRepeatAfter {
			recent = append(recent, at)
		}
	}
	return recent
}

func (s *AlertService) run(queue chan Alert) {
	for a := range queue {
		for _, err := range s.deliver(s.Settings(), a) {
			Logger.Warn("Alert not delivered: ", err)
		}
	}
}

// Record stores an alarm. sender is the address that reported it, and a noisy
// one is only written down so many times per ten minutes. Unverified reports are
// counted apart, so they cannot use up a real device's share.
func (s *AlertService) Record(a *model.Alarm, sender string, verified bool) {
	s.mu.Lock()
	if s.alarms == nil || len(s.alarms) > 5000 {
		s.alarms = map[string][]time.Time{}
	}
	now := time.Now()
	key := a.Source + "|" + strconv.FormatBool(verified) + "|" + sender
	s.alarms[key] = since(s.alarms[key], now)
	keep := len(s.alarms[key]) < alarmsPerWindow
	if keep {
		s.alarms[key] = append(s.alarms[key], now)
	}
	s.mu.Unlock()
	if !keep {
		return
	}
	if r := []rune(a.Info); len(r) > 2000 {
		a.Info = string(r[:2000])
	}
	if err := DB.Create(a).Error; err != nil {
		Logger.Warn("Could not store an alarm: ", err)
	}
}
