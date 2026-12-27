package service

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lejianwen/rustdesk-api/v2/model"
	log "github.com/sirupsen/logrus"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func insightFixture(t *testing.T) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(t.TempDir()+"/t.db"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Setting{}, &model.ApiToken{}, &model.Alarm{}, &model.LoginLog{}, &model.AuditConn{}, &model.AuditFile{}, &model.AdminActionLog{}); err != nil {
		t.Fatal(err)
	}
	oldDB, oldAll, oldLog := DB, AllService, Logger
	DB, Logger = db, log.New()
	AllService = &Service{SettingService: &SettingService{}, AlertService: &AlertService{}, DeviceService: &DeviceService{}, ApiTokenService: &ApiTokenService{}}
	t.Cleanup(func() { DB, AllService, Logger = oldDB, oldAll, oldLog })
}

func TestTelegramMessage(t *testing.T) {
	var path string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &body)
	}))
	defer srv.Close()
	s := &AlertService{TelegramBase: srv.URL}
	if err := s.post(Webhook{Type: "telegram", BotToken: "123:abc", ChatId: "42"}, Alert{Level: LevelInfo, Title: []Span{{Text: "T"}}}); err != nil {
		t.Fatal(err)
	}
	if path != "/bot123:abc/sendMessage" || body["chat_id"] != "42" || !strings.Contains(body["text"].(string), "T</b>") {
		t.Error(path, body)
	}
}

func TestDeliveryErrorsKeepTheSecret(t *testing.T) {
	err := (&AlertService{}).post(Webhook{Type: "discord", SecretURL: "http://127.0.0.1:1/SECRET"}, Alert{Level: LevelInfo})
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Error(err)
	}
}

func TestMailSubjectCannotAddHeaders(t *testing.T) {
	got := qEncode("Hi\r\nBcc: x@y.z = ü?")
	if strings.ContainsAny(got, "\r\n ?") || !strings.Contains(got, "=C3=BC") {
		t.Error(got)
	}
}

func TestPolicyKeepsClearedSettingsAsEmpty(t *testing.T) {
	insightFixture(t)
	d := AllService.DeviceService
	first, err := d.SavePolicy(map[string]string{"enable-audio": "N", "auto-disconnect-timeout": "10", "enable-camera": ""})
	if err != nil || len(first.Options) != 2 {
		t.Fatal(first, err)
	}
	second, err := d.SavePolicy(map[string]string{"enable-audio": "Y"})
	if err != nil || second.Options["auto-disconnect-timeout"] != "" || len(second.Options) != 2 || second.ModifiedAt <= first.ModifiedAt {
		t.Fatal(second, err)
	}
	for _, bad := range []map[string]string{{"rm": "Y"}, {"enable-audio": "maybe"}, {"auto-disconnect-timeout": "0"}} {
		if _, err := d.SavePolicy(bad); err == nil {
			t.Error("accepted", bad)
		}
	}
}

func TestApiTokenExpiry(t *testing.T) {
	insightFixture(t)
	s := AllService.ApiTokenService
	plain, row, err := s.Create("x", 1, 1)
	if err != nil || s.Verify(plain) == nil || strings.Contains(row.Hash, plain[4:]) {
		t.Fatal("new token should work and be stored hashed", err)
	}
	DB.Model(row).Update("expires_at", time.Now().Unix()-1)
	if s.Verify(plain) != nil || s.Verify("rda_nope") != nil {
		t.Error("expired and unknown tokens must fail")
	}
}

func TestPruneKeepsEverythingByDefault(t *testing.T) {
	insightFixture(t)
	DB.Create(&model.Alarm{Typ: "x"})
	later := time.Now().AddDate(1, 0, 0)
	if n := AllService.SettingService.Prune(later); n != 0 {
		t.Fatal("removed with retention off", n)
	}
	AllService.SettingService.Save(RetentionSettingName, Retention{Days: 30})
	if n := AllService.SettingService.Prune(later); n != 1 {
		t.Error("expected the old alarm to go", n)
	}
}
