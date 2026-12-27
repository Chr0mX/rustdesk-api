package service

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lejianwen/rustdesk-api/v2/model"
	"github.com/lejianwen/rustdesk-api/v2/utils"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func tfaFixture(t *testing.T) *model.User {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(t.TempDir()+"/t.db"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}); err != nil {
		t.Fatal(err)
	}
	oldDB, oldAll := DB, AllService
	DB, AllService = db, &Service{UserService: &UserService{}, TfaService: &TfaService{}}
	t.Cleanup(func() { DB, AllService = oldDB, oldAll })
	u := &model.User{Username: "admin"}
	db.Create(u)
	return u
}

func code(t *testing.T, secret string, offset int64) string {
	t.Helper()
	c, err := utils.TOTPCode(secret, time.Now().Unix()/30+offset)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTfaEnableSignInAndRecovery(t *testing.T) {
	u := tfaFixture(t)
	s := AllService.TfaService
	secret, uri, err := s.Setup(u, "RustDesk")
	if err != nil || !strings.HasPrefix(uri, "otpauth://totp/") {
		t.Fatal(uri, err)
	}
	if _, err := s.Enable(u, "000000x"); !errors.Is(err, ErrTfaCode) {
		t.Fatal("a wrong code must not enable it: ", err)
	}
	recovery, err := s.Enable(u, code(t, secret, -1))
	if err != nil {
		t.Fatal(err)
	}
	u = AllService.UserService.InfoById(u.Id)
	if !s.Enabled(u) || s.RecoveryLeft(u) != 8 {
		t.Fatal("not stored")
	}

	challenge, _ := s.Challenge(u.Id)
	if _, err := s.Complete(challenge, code(t, secret, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Complete(challenge, code(t, secret, 1)); !errors.Is(err, ErrTfaExpired) {
		t.Error("a challenge works once: ", err)
	}
	challenge, _ = s.Challenge(u.Id)
	if _, err := s.Complete(challenge, code(t, secret, 0)); !errors.Is(err, ErrTfaCode) {
		t.Error("a used code must be refused: ", err)
	}
	if _, err := s.Complete(challenge, recovery[0]); err != nil {
		t.Fatal("recovery code: ", err)
	}
	challenge, _ = s.Challenge(u.Id)
	if _, err := s.Complete(challenge, recovery[0]); !errors.Is(err, ErrTfaCode) {
		t.Error("a recovery code works once: ", err)
	}
}

func TestTfaGuessingIsCutOff(t *testing.T) {
	u := tfaFixture(t)
	s := AllService.TfaService
	secret, _, _ := s.Setup(u, "RustDesk")
	if _, err := s.Enable(u, code(t, secret, -1)); err != nil {
		t.Fatal(err)
	}
	challenge, _ := s.Challenge(u.Id)
	for i := 0; i < tfaChallengeTries; i++ {
		s.Complete(challenge, "not-it")
	}
	if _, err := s.Complete(challenge, code(t, secret, 0)); !errors.Is(err, ErrTfaExpired) {
		t.Error("a challenge allows only a few tries: ", err)
	}
	// New challenges do not reset the count for the account.
	for i := tfaChallengeTries; i < tfaUserTries; i++ {
		c, _ := s.Challenge(u.Id)
		s.Complete(c, "not-it")
	}
	c, _ := s.Challenge(u.Id)
	if _, err := s.Complete(c, code(t, secret, 0)); !errors.Is(err, ErrTfaLocked) {
		t.Error("the account should be locked: ", err)
	}
}
