package service

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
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
}

const AlertSettingName = "alerts"

type alert struct {
	kind, title, message string
	at                   time.Time
}

type AlertService struct {
	mu     sync.Mutex
	queue  chan alert
	seen   map[string]time.Time
	sent   []time.Time
	alarms map[string][]time.Time

	// TelegramBase is overridden in tests.
	TelegramBase string
}

const (
	alertRepeatAfter = 10 * time.Minute
	alertsPerWindow  = 30
)

// clean keeps text that came from a device on one short line.
func clean(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 200 {
		return string(r[:200]) + "…"
	}
	return s
}

func (s *AlertService) Settings() AlertSettings {
	st := AlertSettings{}
	AllService.SettingService.Load(AlertSettingName, &st)
	return st
}

// Emit sends an alert in the background if the event is subscribed. Repeats of
// the same key are held back, and so is a flood of different ones.
func (s *AlertService) Emit(kind, key, title, message string) {
	st := s.Settings()
	subscribed := false
	for _, e := range st.Events {
		subscribed = subscribed || e == kind
	}
	if !subscribed {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.queue == nil {
		s.queue = make(chan alert, 100)
		s.seen = map[string]time.Time{}
		go s.run(s.queue)
	}
	for k, at := range s.seen {
		if now.Sub(at) > alertRepeatAfter {
			delete(s.seen, k)
		}
	}
	if _, repeat := s.seen[kind+"|"+key]; repeat {
		return
	}
	recent := s.sent[:0]
	for _, at := range s.sent {
		if now.Sub(at) <= alertRepeatAfter {
			recent = append(recent, at)
		}
	}
	s.sent = recent
	if len(s.sent) >= alertsPerWindow {
		Logger.Warn("Alert dropped, too many in the last ten minutes: ", title)
		return
	}
	select {
	case s.queue <- alert{kind: kind, title: clean(title), message: clean(message), at: now}:
		s.seen[kind+"|"+key] = now
		s.sent = append(s.sent, now)
	default:
		Logger.Warn("Alert dropped, the queue is full: ", title)
	}
}

func (s *AlertService) run(queue chan alert) {
	for a := range queue {
		for _, err := range s.deliver(s.Settings(), a) {
			Logger.Warn("Alert not delivered: ", err)
		}
	}
}

// Test sends a sample to every enabled destination and returns what failed.
func (s *AlertService) Test(st AlertSettings) []string {
	var failed []string
	errs := s.deliver(st, alert{kind: "test", title: "RustDesk test alert", message: "Alerts from your console arrive here.", at: time.Now()})
	for _, err := range errs {
		failed = append(failed, err.Error())
	}
	return failed
}

func (s *AlertService) deliver(st AlertSettings, a alert) []error {
	var errs []error
	if st.Email.Enabled {
		if err := sendMail(st.Email, a.title, a.message+"\r\n\r\n"+a.at.Format("2006-01-02 15:04:05 MST")); err != nil {
			errs = append(errs, fmt.Errorf("email: %w", err))
		}
	}
	for _, w := range st.Webhooks {
		if !w.Enabled {
			continue
		}
		if err := s.post(w, a); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", w.Type, err))
		}
	}
	return errs
}

var webhookClient = &http.Client{
	Timeout: 10 * time.Second,
	// A redirect would carry the message, and the secret URL's purpose, elsewhere.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (s *AlertService) post(w Webhook, a alert) error {
	text := a.title + "\n" + a.message
	url := w.SecretURL
	var body []byte
	headers := map[string]string{"Content-Type": "application/json"}
	switch w.Type {
	case "discord":
		// No mentions: device names end up in the text.
		body, _ = json.Marshal(map[string]any{"content": text, "allowed_mentions": map[string]any{"parse": []string{}}})
	case "slack":
		escaped := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text)
		body, _ = json.Marshal(map[string]any{"text": escaped})
	case "telegram":
		base := s.TelegramBase
		if base == "" {
			base = "https://api.telegram.org"
		}
		url = base + "/bot" + w.BotToken + "/sendMessage"
		body, _ = json.Marshal(map[string]any{"chat_id": w.ChatId, "text": text})
	case "ntfy":
		body = []byte(a.message)
		headers = map[string]string{"Title": a.title}
	case "generic":
		body, _ = json.Marshal(map[string]any{"event": a.kind, "title": a.title, "message": a.message, "time": a.at.UTC().Format(time.RFC3339)})
	default:
		return errors.New("unknown webhook type")
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return errors.New("the address is not valid")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := webhookClient.Do(req)
	if err != nil {
		// The error text would repeat the secret URL.
		return errors.New("could not reach the server")
	}
	defer res.Body.Close()
	io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return errors.New("answered " + strconv.Itoa(res.StatusCode))
	}
	return nil
}

func oneLine(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

func sendMail(es EmailSettings, subject, text string) error {
	addr := net.JoinHostPort(es.Host, strconv.Itoa(es.Port))
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	var err error
	implicitTLS := es.Port == 465
	if implicitTLS {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{ServerName: es.Host})
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	c, err := smtp.NewClient(conn, es.Host)
	if err != nil {
		return err
	}
	if !implicitTLS {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(&tls.Config{ServerName: es.Host}); err != nil {
				return err
			}
		}
	}
	if es.Username != "" {
		// PlainAuth itself refuses to send a password over an unencrypted link.
		if err := c.Auth(smtp.PlainAuth("", es.Username, es.Password, es.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(oneLine(es.From)); err != nil {
		return err
	}
	var to []string
	for _, r := range strings.Split(es.To, ",") {
		if r = strings.TrimSpace(oneLine(r)); r != "" {
			to = append(to, r)
			if err := c.Rcpt(r); err != nil {
				return err
			}
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: =?UTF-8?q?%s?=\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n",
		oneLine(es.From), strings.Join(to, ", "), qEncode(subject), time.Now().Format(time.RFC1123Z), text)
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// qEncode encodes a header word so that any character survives.
func qEncode(s string) string {
	var b strings.Builder
	for _, c := range []byte(oneLine(s)) {
		switch {
		case c == ' ':
			b.WriteByte('_')
		case c > 32 && c < 127 && c != '=' && c != '?' && c != '_':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "=%02X", c)
		}
	}
	return b.String()
}

// Record stores an alarm and raises the matching alert. A noisy address is
// only written down a few times per ten minutes.
func (s *AlertService) Record(a *model.Alarm, event, title, message string) {
	s.mu.Lock()
	if s.alarms == nil || len(s.alarms) > 5000 {
		s.alarms = map[string][]time.Time{}
	}
	now := time.Now()
	key := a.Source + "|" + a.Ip + "|" + a.PeerId
	recent := s.alarms[key][:0]
	for _, at := range s.alarms[key] {
		if now.Sub(at) <= alertRepeatAfter {
			recent = append(recent, at)
		}
	}
	keep := len(recent) < 30
	if keep {
		recent = append(recent, now)
	}
	s.alarms[key] = recent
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
	s.Emit(event, key+"|"+a.Typ, title, message)
}

// LoginFailed records a refused sign-in.
func (s *AlertService) LoginFailed(ip, username string, banned bool) {
	typ, event, title := "login_failed", EventLoginFailed, "Failed sign-in to the console"
	if banned {
		typ, event, title = "login_banned", EventLoginBanned, "An address was banned after failed sign-ins"
	}
	s.Record(&model.Alarm{Source: model.AlarmFromServer, Typ: typ, Ip: ip, Info: clean(username)},
		event, title, fmt.Sprintf("User %q from %s", clean(username), ip))
}
