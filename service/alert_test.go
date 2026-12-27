package service

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lejianwen/rustdesk-api/v2/model"
	"github.com/lejianwen/rustdesk-api/v2/utils"
)

type sentAlert struct {
	Event, Title, Summary, Level string
	Colour                       int
	Fields                       []struct{ Name, Value string }
}

// field finds a line by its label, ignoring the icon in front.
func (a sentAlert) field(name string) string {
	for _, f := range a.Fields {
		if f.Name == name || strings.HasSuffix(f.Name, " "+name) {
			return f.Value
		}
	}
	return ""
}

// alertFixture subscribes a webhook to everything and hands back what arrives.
func alertFixture(t *testing.T) chan sentAlert {
	t.Helper()
	insightFixture(t)
	if err := DB.AutoMigrate(&model.Peer{}, &model.User{}); err != nil {
		t.Fatal(err)
	}
	got := make(chan sentAlert, 200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := sentAlert{}
		json.NewDecoder(r.Body).Decode(&a)
		got <- a
	}))
	t.Cleanup(srv.Close)
	AllService.SettingService.Save(AlertSettingName, AlertSettings{Events: AlertEvents,
		Webhooks: []Webhook{{Id: "1", Type: "generic", Enabled: true, SecretURL: srv.URL}}})
	DB.Create(&model.Peer{Id: "555", Uuid: "u1", Hostname: "study-pc", Os: "linux"})
	return got
}

func next(t *testing.T, got chan sentAlert) sentAlert {
	t.Helper()
	select {
	case a := <-got:
		return a
	case <-time.After(5 * time.Second):
		t.Fatal("no alert arrived")
		return sentAlert{}
	}
}

func quiet(t *testing.T, got chan sentAlert) {
	t.Helper()
	select {
	case a := <-got:
		t.Fatal("unexpected alert", a)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestConnectionAlertNeedsTheDevicesUuid(t *testing.T) {
	got := alertFixture(t)
	conn := &model.AuditConn{PeerId: "555", FromPeer: "999", FromName: "Alex", Ip: "203.0.113.9"}
	AllService.AlertService.ConnectionStarted(conn, "forged", 3, 1)
	quiet(t, got)
	AllService.AlertService.ConnectionStarted(conn, "u1", 3, 1)
	a := next(t, got)
	for name, want := range map[string]string{"From": "Alex", "ID": "999", "Device": "study-pc (555)", "Session": "Remote desktop",
		"Address": "203.0.113.9 (internet)", "Let in by": "Permanent password + two-factor code",
		"History": "First time in the connection log", "Your device": "", "Console account": "", "User on PC": ""} {
		if a.field(name) != want {
			t.Errorf("%s = %q, want %q", name, a.field(name), want)
		}
	}
	if a.Title != "🔌 Someone connected" || a.Summary != "Alex connected to study-pc." || a.Level != LevelWarning || a.Colour != 0xD97706 {
		t.Error(a.Title, a.Summary, a.Level, a.Colour)
	}
}

func TestHistoryOfWhoConnected(t *testing.T) {
	got := alertFixture(t)
	DB.Create(&model.User{Username: "boss"})
	DB.Create(&model.LoginLog{UserId: 1, DeviceId: "999"})
	DB.Create(&model.Peer{Id: "999", Uuid: "u2", Hostname: "my-laptop"})
	DB.Create(&model.AuditConn{PeerId: "555", FromPeer: "999", Ip: "203.0.113.9"})
	DB.Create(&model.AuditConn{PeerId: "other", FromPeer: "999", Ip: "198.51.100.1"})
	AllService.AlertService.ConnectionStarted(&model.AuditConn{IdModel: model.IdModel{Id: 9}, PeerId: "555", FromPeer: "999", Ip: "203.0.113.9"}, "u1", 3, 0)
	a := next(t, got)
	if h := a.field("History"); !strings.HasPrefix(h, "1 earlier to this PC · first seen ") || !strings.HasSuffix(h, "· known address") {
		t.Error(h)
	}
	if a.field("Console account") != "Signed in to your console as boss" || a.field("Your device") != "my-laptop" || a.Colour != 0x32CF41 {
		t.Error(a.Fields, a.Colour)
	}
}

func TestSavedLayoutIsUsed(t *testing.T) {
	got := alertFixture(t)
	l := Layout{Title: "Knock {nonsense}", Summary: "**{from}** on {device}", Colour: "#000001", Footer: "{server_name}",
		Fields: []LayoutField{{Label: "Where", Value: "{ip}"}, {Label: "Gone", Value: "used {console_account}"}, {Label: "Kept", Value: "always"}}}
	if err := l.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := AllService.AlertService.SaveLayout(EventConnection, &l); err != nil {
		t.Fatal(err)
	}
	AllService.AlertService.ConnectionStarted(&model.AuditConn{PeerId: "555", FromPeer: "999", Ip: "203.0.113.9"}, "u1", 0, 0)
	a := next(t, got)
	// The switch for new visitors is off, so the chosen colour stays.
	if a.Title != "Knock {nonsense}" || a.Summary != "999 on study-pc" || a.Colour != 1 {
		t.Error(a.Title, a.Summary, a.Colour)
	}
	if len(a.Fields) != 2 || a.Fields[0].Name != "Where" || a.Fields[1].Value != "always" {
		t.Error(a.Fields)
	}
	AllService.AlertService.SaveLayout(EventConnection, nil)
	if AllService.AlertService.Layouts()[EventConnection].Title != DefaultLayout(EventConnection).Title {
		t.Error("reset did not restore the default")
	}
}

func TestDefaultLayoutsAreValid(t *testing.T) {
	for _, kind := range AlertEvents {
		l := DefaultLayout(kind)
		if err := l.Validate(); err != nil {
			t.Error(kind, err)
		}
		a := Sample(kind, l)
		if len(a.Fields) < 2 || strings.Contains(plainText(a), "{") {
			t.Error(kind, plainText(a))
		}
	}
	for _, bad := range []Layout{{Colour: "#000000"}, {Title: "t", Colour: "red"},
		{Title: "t", Colour: "#000000", Fields: []LayoutField{{Value: "no label"}}}} {
		if bad.Validate() == nil {
			t.Error("accepted", bad)
		}
	}
}

func TestMissingDetailsLeaveNoLitter(t *testing.T) {
	d := &Draft{Details: map[string]string{}}
	d.Set("from_name", "Alex")
	d.Set("device", "pc")
	got := func(text string) string {
		s, _, _ := spans(EventConnection, text, d, "", false)
		return raw(s)
	}
	for text, want := range map[string]string{"{from_name} ({from_id})": "Alex", "{device} • {server_version}": "pc",
		"{os} | {device} (x)": "pc (x)", "call() {from_name}": "call() Alex"} {
		if got(text) != want {
			t.Errorf("%q became %q", text, got(text))
		}
	}
}

func TestOnlyPublicAddressesGetLookupLinks(t *testing.T) {
	for ip, want := range map[string]bool{"203.0.113.9": true, "192.168.1.5": false, "127.0.0.1": false, "": false, "x) [y](z": false} {
		if (lookupLinks(ip) != nil) != want {
			t.Error(ip)
		}
	}
}

func TestBlockedAlarmKeepsTheOtherSidesAddress(t *testing.T) {
	got := alertFixture(t)
	info := `{"ip":"198.51.100.4","id":"9","name":"x"}`
	AllService.AlertService.Blocked("six_attempts", "555", "u1", info, "192.0.2.10")
	if a := next(t, got); a.field("Address") != "198.51.100.4 (internet)" || a.Summary != "6 wrong passwords in a minute on study-pc." {
		t.Error(a)
	}
	row := model.Alarm{}
	DB.Last(&row)
	if row.Ip != "198.51.100.4" {
		t.Error("stored", row.Ip)
	}
	AllService.AlertService.Blocked("six_attempts", "555", "forged", info, "192.0.2.10")
	quiet(t, got)
}

func TestOneSenderCannotFillTheAlarmLog(t *testing.T) {
	alertFixture(t)
	for i := 0; i < 90; i++ {
		AllService.AlertService.Blocked("six_attempts", "made-up-"+strconv.Itoa(i), "x", "{}", "192.0.2.10")
	}
	var n int64
	DB.Model(&model.Alarm{}).Count(&n)
	if n != alarmsPerWindow {
		t.Error("stored", n)
	}
}

func TestOnlyRealAccountNamesLeaveTheServer(t *testing.T) {
	got := alertFixture(t)
	DB.Create(&model.User{Username: "admin"})
	limiter := utils.NewLoginLimiter(utils.SecurityPolicy{CaptchaThreshold: 9, BanThreshold: 3})
	fail := func(name string) sentAlert {
		limiter.RecordFailedAttempt("192.0.2.10")
		AllService.AlertService.LoginFailed(limiter, FailedLogin{Ip: "192.0.2.10", Username: name, Door: "Console"})
		return next(t, got)
	}
	a := fail("my-secret-password")
	b, _ := json.Marshal(a)
	if strings.Contains(string(b), "my-secret") || a.field("Failures") != "1 of 3 before a ban" || !strings.Contains(a.Summary, "an unknown name") {
		t.Error(string(b))
	}
	if a = fail("admin"); !strings.Contains(a.Summary, "for admin on") {
		t.Error(a)
	}
	if a = fail("admin"); a.Event != EventLoginBanned || a.Level != LevelCritical || a.field("Banned for") != "30 minutes" {
		t.Error(a)
	}
}

func TestFloodOfOneKindLeavesTheOthers(t *testing.T) {
	got := alertFixture(t)
	for i := 0; i < alertsPerWindow+10; i++ {
		AllService.AlertService.NewDevice(&model.Peer{Id: strconv.Itoa(i)}, "192.0.2.10")
	}
	for i := 0; i < alertsPerWindow; i++ {
		next(t, got)
	}
	quiet(t, got)
	AllService.AlertService.SecurityChange("k", "Password changed", "/my/security", "admin", "192.0.2.10", nil)
	if a := next(t, got); a.Title != "⚠️ Password changed" {
		t.Error(a)
	}
}

func TestOutsideTextStaysText(t *testing.T) {
	bad := "[click](https://evil.example) @everyone <!channel> <script>x</script> `tick\nsecond line"
	d := &Draft{Details: map[string]string{}, Level: LevelInfo}
	d.Set("device", bad)
	d.Set("from", bad)
	d.Set("from_name", bad)
	a := Render(EventConnection, DefaultLayout(EventConnection), d, time.Now())
	// Inside `code` nothing is a link or a mention, as long as it cannot be closed.
	outsideCode := func(s string) string {
		parts := strings.Split(s, "`")
		var out []string
		for i := 0; i < len(parts); i += 2 {
			out = append(out, parts[i])
		}
		return strings.Join(out, " ")
	}
	codeTags := regexp.MustCompile(`(?s)<code>.*?</code>`)
	discord := discordCard(a).(map[string]any)["embeds"].([]any)[0].(map[string]any)
	texts := []string{discord["title"].(string), discord["description"].(string)}
	for _, f := range discord["fields"].([]map[string]any) {
		texts = append(texts, outsideCode(f["value"].(string)))
	}
	var slack []string
	for _, b := range slackBlocks(a).(map[string]any)["blocks"].([]any) {
		block := b.(map[string]any)
		if t, ok := block["text"].(map[string]any); ok {
			slack = append(slack, t["text"].(string))
		}
		if fields, ok := block["fields"].([]any); ok {
			for _, f := range fields {
				slack = append(slack, outsideCode(f.(map[string]any)["text"].(string)))
			}
		}
	}
	for name, out := range map[string]string{
		"discord":  strings.Join(texts, "\n"),
		"slack":    strings.Join(slack, "\n"),
		"telegram": codeTags.ReplaceAllString(telegramHTML(a, "1").(map[string]any)["text"].(string), ""),
		"email":    codeTags.ReplaceAllString(emailHTML(a), ""),
		"plain":    plainText(a),
	} {
		for _, leak := range []string{"https://evil", "@everyone", "<!channel>", "<script>"} {
			// Discord and plain text do not read HTML, so those stay as typed.
			if (name == "discord" || name == "plain") && strings.HasPrefix(leak, "<") {
				continue
			}
			if strings.Contains(out, leak) {
				t.Errorf("%s lets %q through: %s", name, leak, out)
			}
		}
	}
	if html := emailHTML(a); strings.Contains(html, "<script>") {
		t.Error("markup inside code is live", html)
	}
	summary := discord["description"].(string)
	if strings.Contains(summary, "https://evil") || strings.Contains(summary, "@everyone") || !strings.Contains(summary, `\[click\]`) {
		t.Error(summary)
	}
}

func TestDiscordLimits(t *testing.T) {
	a := Alert{Title: []Span{{Text: strings.Repeat("*", 400)}}, At: time.Now()}
	for i := 0; i < 40; i++ {
		a.Fields = append(a.Fields, AlertField{Name: []Span{{Text: "n"}}, Value: []Span{{Text: strings.Repeat("_", 900), Data: true}}})
	}
	embed := discordCard(a).(map[string]any)["embeds"].([]any)[0].(map[string]any)
	total := len([]rune(embed["title"].(string)))
	fields := embed["fields"].([]map[string]any)
	for _, f := range fields {
		if n := len([]rune(f["value"].(string))); n > 1024 {
			t.Error("value", n)
		} else {
			total += n + 1
		}
	}
	if len(fields) == 0 || len(fields) > 25 || total > 6000 || len([]rune(embed["title"].(string))) > 256 {
		t.Error(len(fields), total)
	}
}

func TestRefusedFormattingIsResentPlain(t *testing.T) {
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		if strings.Contains(string(b), "embeds") {
			w.WriteHeader(400)
		}
	}))
	defer srv.Close()
	err := (&AlertService{}).post(Webhook{Type: "discord", SecretURL: srv.URL}, Alert{Level: LevelInfo, Title: []Span{{Text: "Hi"}}})
	if err == nil || !strings.Contains(err.Error(), "plain text") || len(bodies) != 2 || !strings.Contains(bodies[1], "Hi") {
		t.Error(err, bodies)
	}
}

func TestRepeatTimeIsASetting(t *testing.T) {
	got := alertFixture(t)
	setMinutes := func(m int) {
		st := AllService.AlertService.Settings()
		st.ConnectionRepeat = m
		AllService.SettingService.Save(AlertSettingName, st)
	}
	connect := func() {
		AllService.AlertService.ConnectionStarted(&model.AuditConn{PeerId: "555", FromPeer: "999", Ip: "203.0.113.9"}, "u1", 3, 0)
	}
	connect() // unset means every time
	next(t, got)
	connect()
	next(t, got)
	setMinutes(10)
	connect()
	quiet(t, got)
	setMinutes(0) // a shorter time applies to what was already sent
	connect()
	next(t, got)

	// Other kinds keep their own ten minutes.
	AllService.AlertService.NewDevice(&model.Peer{Id: "7"}, "192.0.2.10")
	next(t, got)
	AllService.AlertService.NewDevice(&model.Peer{Id: "7"}, "192.0.2.10")
	quiet(t, got)
}

func TestReusedConnectionNumberMeansTheNewestEntry(t *testing.T) {
	insightFixture(t)
	DB.Create(&model.AuditConn{PeerId: "555", ConnId: 1001, Ip: "old"})
	DB.Create(&model.AuditConn{PeerId: "555", ConnId: 1001, Ip: "new"})
	if got := (&AuditService{}).InfoByPeerIdAndConnId("555", 1001); got.Ip != "new" {
		t.Error(got.Ip)
	}
	if got := (&AuditService{}).InfoByPeerIdAndConnId("555", 2); got.Id != 0 {
		t.Error("found", got)
	}
}

func TestSamplesSayTheyAreTests(t *testing.T) {
	got := alertFixture(t)
	AllService.AlertService.Test(AllService.AlertService.Settings())
	if a := next(t, got); a.Title != "Test: 🔌 Someone connected" {
		t.Error(a.Title)
	}
}
