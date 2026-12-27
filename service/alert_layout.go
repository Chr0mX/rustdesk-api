package service

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// A layout is how one kind of alert is worded. It is plain data edited in the
// console: text holding {details}, with **bold** as the only markup.

type LayoutField struct {
	Label  string `json:"label"`
	Value  string `json:"value"`
	Inline bool   `json:"inline"` // sit beside its neighbours
	Copy   bool   `json:"copy"`   // show the details as tap-to-copy text
}

type Layout struct {
	Title   string        `json:"title"`
	Summary string        `json:"summary"`
	Colour  string        `json:"colour"` // #RRGGBB
	Footer  string        `json:"footer"`
	Sender  string        `json:"sender"`   // Discord sender name, if not the webhook's own
	FlagNew bool          `json:"flag_new"` // amber when the visitor or address is new
	Fields  []LayoutField `json:"fields"`
}

const LayoutSettingName = "alert_layouts"

const (
	colourGreen = "#32CF41"
	colourRed   = "#E93F3F"
	colourAmber = "#D97706"
	colourBlue  = "#2563EB"
)

const defaultFooter = "{server_name} • {server_version}"

func line(label, value string) LayoutField {
	return LayoutField{Label: label, Value: value}
}
func copyable(label, value string) LayoutField {
	return LayoutField{Label: label, Value: value, Copy: true}
}
func chip(label, value string) LayoutField {
	return LayoutField{Label: label, Value: value, Inline: true, Copy: true}
}
func beside(label, value string) LayoutField {
	return LayoutField{Label: label, Value: value, Inline: true}
}

var (
	addressLine = copyable("🌐 Address", "{ip_links}\n{ip} ({ip_type})")
	serverLine  = line("🗂️ Server", "{console_link}")
)

// DefaultLayout is what an alert looks like until someone changes it.
func DefaultLayout(kind string) Layout {
	l := Layout{Footer: defaultFooter, Colour: colourBlue}
	switch kind {
	case EventConnection:
		l.Title, l.Summary = "🔌 Someone connected", "**{from}** connected to **{device}**."
		l.Colour, l.FlagNew = colourGreen, true
		l.Fields = []LayoutField{chip("📱 From", "{from_name}"), chip("🆔 ID", "{from_id}"), chip("🖥️ Session", "{session}"),
			copyable("💻 Device", "{device} ({device_id})"), line("👤 User on PC", "{pc_user}"), line("🔑 Let in by", "{auth}"),
			line("📌 Your device", "{own_device}"), addressLine, line("🕘 History", "{history}"),
			line("🔐 Console account", "Signed in to your console as {console_account}"), line("⚙️ PC", "{pc}"), serverLine}
	case EventDeviceAlarm:
		l.Title, l.Summary, l.Colour = "🚫 Connection blocked", "{what} on **{device}**.", colourRed
		l.Fields = []LayoutField{chip("📱 From", "{from_name}"), chip("🆔 ID", "{from_id}"), chip("🖥️ Session", "{session}"),
			copyable("💻 Device", "{device} ({device_id})"), line("📝 Detail", "{detail}"), addressLine, line("⚙️ PC", "{pc}"), serverLine}
	case EventLoginFailed:
		l.Title, l.Colour = "🚫 Login Failed", colourRed
		l.Summary = "A failed sign-in was made for **{account}** on **{server_name}**."
		l.Fields = []LayoutField{beside("📍 Where", "{where}"), beside("❓ Reason", "{reason}"), copyable("💻 Device", "{client_device}"),
			addressLine, line("🔢 Failures", "{failures}"), serverLine}
	case EventLoginBanned:
		l.Title, l.Colour = "⛔ Address banned", colourRed
		l.Summary = "Too many failed sign-ins for **{account}** on **{server_name}**."
		l.Fields = []LayoutField{beside("📍 Where", "{where}"), beside("⏳ Banned for", "{ban_time}"), addressLine, serverLine}
	case EventSignIn:
		l.Title, l.Summary = "🔓 Login Successful", "**{account}** signed in to **{server_name}**."
		l.Colour, l.FlagNew = colourGreen, true
		l.Fields = []LayoutField{chip("📱 Through", "{through}"), chip("💻 Platform", "{platform}"), chip("🔑 Method", "{method}"),
			copyable("🖥️ Device", "{client_device}"), beside("🛡️ Two-factor", "{two_factor}"), beside("📡 Address is", "{address_history}"),
			addressLine, serverLine}
	case EventNewDevice:
		l.Title, l.Summary = "🆕 New device", "**{device}** registered with **{server_name}**."
		l.Fields = []LayoutField{chip("🆔 ID", "{device_id}"), chip("👤 User on PC", "{pc_user}"), chip("📦 App", "{app_version}"),
			line("💿 System", "{os}"), line("🧠 Processor", "{cpu}"), line("💾 Memory", "{memory}"), addressLine,
			line("🙍 Owner", "{owner}"), serverLine}
	case EventSecurity:
		l.Title, l.Summary, l.Colour = "⚠️ {change}", "Account **{account}** on **{server_name}**.", colourAmber
		l.Fields = []LayoutField{chip("🏷️ Token", "{token}"), beside("📅 Expires", "{expires}"), addressLine, serverLine}
	}
	return l
}

// AlertDetails lists what each kind of alert can show.
var AlertDetails = func() map[string][]string {
	address := []string{"ip", "ip_type", "ip_links"}
	pc := []string{"pc", "app_version", "cpu", "memory", "owner"}
	device := []string{"device", "device_id", "os", "pc_user"}
	viewer := []string{"from", "from_name", "from_id", "session"}
	all := []string{"server_name", "server_version", "console_link", "time"}
	join := func(groups ...[]string) (out []string) {
		for _, g := range groups {
			out = append(out, g...)
		}
		return append(out, all...)
	}
	return map[string][]string{
		EventConnection: join(viewer, device, []string{"auth", "own_device"}, address,
			[]string{"history", "earlier", "first_seen", "last_seen", "address_history", "console_account"}, pc),
		EventDeviceAlarm: join([]string{"what", "detail"}, viewer, device, address, pc),
		EventLoginFailed: join([]string{"account", "where", "reason", "client_device", "failures"}, address),
		EventLoginBanned: join([]string{"account", "where", "ban_time", "client_device"}, address),
		EventSignIn:      join([]string{"account", "through", "platform", "client_device", "method", "two_factor", "address_history"}, address),
		EventNewDevice:   join(device, []string{"app_version", "cpu", "memory", "owner"}, address),
		EventSecurity:    join([]string{"change", "account", "token", "expires"}, address),
	}
}()

// Layouts returns the layout in force for every kind of alert.
func (s *AlertService) Layouts() map[string]Layout {
	saved := map[string]Layout{}
	AllService.SettingService.Load(LayoutSettingName, &saved)
	out := map[string]Layout{}
	for _, kind := range AlertEvents {
		if l, ok := saved[kind]; ok {
			out[kind] = l
		} else {
			out[kind] = DefaultLayout(kind)
		}
	}
	return out
}

// SaveLayout keeps a changed layout, or forgets it when l is nil.
func (s *AlertService) SaveLayout(kind string, l *Layout) error {
	saved := map[string]Layout{}
	AllService.SettingService.Load(LayoutSettingName, &saved)
	if l == nil {
		delete(saved, kind)
	} else {
		saved[kind] = *l
	}
	return AllService.SettingService.Save(LayoutSettingName, saved)
}

var colourPattern = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// Validate keeps a layout within what the destinations accept.
func (l Layout) Validate() error {
	long := func(s string, n int) bool { return len([]rune(s)) > n }
	switch {
	case strings.TrimSpace(l.Title) == "":
		return errors.New("the title cannot be empty")
	case long(l.Title, 200) || long(l.Summary, 1000) || long(l.Footer, 200):
		return errors.New("the title (200), summary (1000) or footer (200) is too long")
	case long(l.Sender, 80):
		return errors.New("the sender name is too long")
	case !colourPattern.MatchString(l.Colour):
		return errors.New("the colour must look like #32CF41")
	case len(l.Fields) > 20:
		return errors.New("at most 20 fields")
	}
	for _, f := range l.Fields {
		if strings.TrimSpace(f.Label) == "" || long(f.Label, 100) || long(f.Value, 400) {
			return errors.New("each field needs a label (up to 100) and a value of up to 400 characters")
		}
	}
	return nil
}

// Span is a piece of rendered text, marked so that each destination can show
// it safely.
type Span struct {
	Text string `json:"text"`
	URL  string `json:"url,omitempty"`
	Bold bool   `json:"bold,omitempty"`
	Code bool   `json:"code,omitempty"`
	Data bool   `json:"-"` // came from outside, so it stays plain text
	Link bool   `json:"-"` // part of a set of links, left out of plain text
}

type AlertField struct {
	Name   []Span `json:"name"`
	Value  []Span `json:"value"`
	Inline bool   `json:"inline"`
}

// Alert is one message, worded but not yet laid out for a destination.
type Alert struct {
	Kind    string       `json:"kind"`
	Level   string       `json:"level"` // how urgent, for ntfy
	Colour  int          `json:"colour"`
	Title   []Span       `json:"title"`
	Summary []Span       `json:"summary"`
	Fields  []AlertField `json:"fields"`
	Footer  []Span       `json:"footer"`
	Sender  string       `json:"sender"`
	Link    string       `json:"link"` // console page about it
	At      time.Time    `json:"at"`
}

// Draft is what is known about something that happened.
type Draft struct {
	Details map[string]string
	Level   string
	Page    string // console page, such as "/auditConn"
	New     bool   // the visitor or address has not been seen before
}

// Set records a detail, leaving out empty ones. Much of this text comes from
// devices and visitors, so each value is kept to one short line.
func (d *Draft) Set(name, value string) {
	if value = clean(value); value != "" {
		d.Details[name] = value
	}
}

var detailPattern = regexp.MustCompile(`\{([a-z_]+)\}`)

// spans fills one line of text. used counts the details it names, and found how
// many of those had something to say.
func spans(kind, text string, d *Draft, link string, asCode bool) (out []Span, used, found int) {
	known := map[string]bool{}
	for _, name := range AlertDetails[kind] {
		known[name] = true
	}
	bold, missing := false, false
	literal := func(s string) {
		// Brackets left round a detail that was not there go too.
		if last := len(out) - 1; missing && last >= 0 && !out[last].Data && strings.HasSuffix(out[last].Text, "(") && strings.HasPrefix(s, ")") {
			out[last].Text, s = strings.TrimRight(strings.TrimSuffix(out[last].Text, "("), " "), s[1:]
		}
		missing = false
		for i, part := range strings.Split(s, "**") {
			if i > 0 {
				bold = !bold
			}
			if part != "" {
				out = append(out, Span{Text: part, Bold: bold})
			}
		}
	}
	rest := 0
	for _, m := range detailPattern.FindAllStringSubmatchIndex(text, -1) {
		name := text[m[2]:m[3]]
		if !known[name] {
			continue // left as typed, so a mistake can be seen
		}
		literal(text[rest:m[0]])
		rest = m[1]
		used++
		before := found
		switch name {
		case "ip_links":
			links := lookupLinks(d.Details["ip"])
			for i, l := range links {
				if i > 0 {
					out = append(out, Span{Text: " • ", Link: true, Bold: bold})
				}
				out = append(out, Span{Text: l[0], URL: l[1], Link: true, Bold: bold})
			}
			if len(links) > 0 {
				found++
			}
		case "console_link":
			if link != "" {
				out = append(out, Span{Text: "Open in console", URL: link, Link: true, Bold: bold})
				found++
			}
		default:
			if v := d.Details[name]; v != "" {
				out = append(out, Span{Text: v, Data: true, Bold: bold, Code: asCode})
				found++
			}
		}
		missing = found == before
	}
	literal(text[rest:])
	return trimSpans(out), used, found
}

// trimSpans drops space and separators left at either end by missing details.
func trimSpans(in []Span) []Span {
	for len(in) > 0 && in[0].URL == "" && !in[0].Data {
		if in[0].Text = strings.TrimLeft(in[0].Text, " \n•·|"); in[0].Text != "" {
			break
		}
		in = in[1:]
	}
	for len(in) > 0 && in[len(in)-1].URL == "" && !in[len(in)-1].Data {
		last := len(in) - 1
		if in[last].Text = strings.TrimRight(in[last].Text, " \n•·|"); in[last].Text != "" {
			break
		}
		in = in[:last]
	}
	return in
}

// Render words an alert. A field naming only details that are unknown this time
// is left out, which saves layouts from needing conditions.
func Render(kind string, l Layout, d *Draft, at time.Time) Alert {
	d.Set("server_name", serverName())
	d.Set("server_version", serverVersion())
	d.Set("time", at.Format("2 Jan 2006 15:04 MST"))
	link := consoleLink(d.Page)

	a := Alert{Kind: kind, Level: d.Level, Sender: clean(l.Sender), Link: link, At: at}
	a.Colour = parseColour(l.Colour)
	if d.New && l.FlagNew {
		a.Level, a.Colour = LevelWarning, parseColour(colourAmber)
	}
	a.Title, _, _ = spans(kind, l.Title, d, link, false)
	a.Summary, _, _ = spans(kind, l.Summary, d, link, false)
	a.Footer, _, _ = spans(kind, l.Footer, d, link, false)
	for _, f := range l.Fields {
		value, used, found := spans(kind, f.Value, d, link, f.Copy)
		if len(value) == 0 || (used > 0 && found == 0) {
			continue
		}
		name, _, _ := spans(kind, f.Label, d, link, false)
		a.Fields = append(a.Fields, AlertField{Name: name, Value: value, Inline: f.Inline})
	}
	return a
}

func parseColour(s string) int {
	n, err := strconv.ParseInt(strings.TrimPrefix(s, "#"), 16, 32)
	if err != nil {
		return 0
	}
	return int(n)
}

func serverName() string {
	if Config != nil && Config.Admin.Title != "" {
		return Config.Admin.Title
	}
	return "RustDesk"
}

func serverVersion() string {
	return strings.TrimSpace((&AppService{}).GetAppVersion())
}
