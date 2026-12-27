package service

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lejianwen/rustdesk-api/v2/model"
	"github.com/lejianwen/rustdesk-api/v2/utils"
)

type sentAlert struct {
	Event, Title, Level string
	Fields              []AlertField
}

func (a sentAlert) field(name string) string {
	for _, f := range a.Fields {
		if f.Name == name {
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
	for name, want := range map[string]string{"Device": "study-pc (555), linux", "From": "Alex (999), not one of your devices",
		"Address": "203.0.113.9 (internet)", "Session": "Remote desktop", "Let in by": "Permanent password + two-factor code"} {
		if a.field(name) != want {
			t.Errorf("%s = %q, want %q", name, a.field(name), want)
		}
	}
	if a.Level != LevelWarning || a.Title != "Someone connected to study-pc" {
		t.Error(a.Level, a.Title)
	}
}

func TestBlockedAlarmKeepsTheOtherSidesAddress(t *testing.T) {
	got := alertFixture(t)
	info := `{"ip":"198.51.100.4","id":"9","name":"x"}`
	AllService.AlertService.Blocked("six_attempts", "555", "u1", info, "192.0.2.10")
	if a := next(t, got); a.field("Address") != "198.51.100.4 (internet)" || a.field("What happened") != "6 wrong passwords in a minute" {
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
	if strings.Contains(string(b), "my-secret") || a.field("Failures") != "1 of 3 before a ban" {
		t.Error(string(b))
	}
	if a = fail("admin"); a.field("Account") != "admin" {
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
	AllService.AlertService.SecurityChange("k", "Password changed", "/my/security", "admin", "192.0.2.10")
	if a := next(t, got); a.Title != "Password changed" {
		t.Error(a)
	}
}

func TestOutsideTextStaysText(t *testing.T) {
	a := Alert{Level: LevelInfo, Title: "T", At: time.Now()}
	a.Add("Device", "[click](https://evil.example) @everyone <!channel> <script>x</script>\nsecond line")
	enc := func(v any) string {
		var b strings.Builder
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		e.Encode(v)
		return b.String()
	}
	for name, out := range map[string]string{"discord": enc(discordCard(a)), "slack": enc(slackBlocks(a)),
		"telegram": enc(telegramHTML(a, "1")), "email": emailHTML(a)} {
		for _, bad := range []string{"https://evil", "@everyone", "<!channel>", "<script>", `\nsecond`} {
			if strings.Contains(out, bad) {
				t.Errorf("%s lets %q through: %s", name, bad, out)
			}
		}
	}
	if d := enc(discordCard(a)); !strings.Contains(d, `\\[click\\]`) {
		t.Error("masked link not escaped", d)
	}
}

func TestDiscordLimits(t *testing.T) {
	a := Alert{Level: LevelInfo, Title: strings.Repeat("*", 400), At: time.Now()}
	for i := 0; i < 40; i++ {
		a.Fields = append(a.Fields, AlertField{"n", strings.Repeat("_", 900)})
	}
	embed := discordCard(a).(map[string]any)["embeds"].([]any)[0].(map[string]any)
	fields := embed["fields"].([]map[string]any)
	if len(fields) != 25 || len([]rune(fields[0]["value"].(string))) > 1024 || len([]rune(embed["title"].(string))) > 256 {
		t.Error(len(fields))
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
	err := (&AlertService{}).post(Webhook{Type: "discord", SecretURL: srv.URL}, Alert{Level: LevelInfo, Title: "Hi"})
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
