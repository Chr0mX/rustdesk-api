package service

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/lejianwen/rustdesk-api/v2/model"
)

// ApiTokenPrefix marks a read-only script token, as opposed to a session.
const ApiTokenPrefix = "rda_"

type ApiTokenService struct{}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

// Create returns the token itself once; only its hash is kept.
func (s *ApiTokenService) Create(name string, userId uint, days int) (string, *model.ApiToken, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	plain := ApiTokenPrefix + hex.EncodeToString(b)
	t := &model.ApiToken{Name: name, Hash: hashToken(plain), Prefix: plain[:len(ApiTokenPrefix)+4], UserId: userId}
	if days > 0 {
		t.ExpiresAt = time.Now().AddDate(0, 0, days).Unix()
	}
	return plain, t, DB.Create(t).Error
}

// Verify returns the token row for a valid, unexpired token.
func (s *ApiTokenService) Verify(plain string) *model.ApiToken {
	t := &model.ApiToken{}
	DB.Where("hash = ?", hashToken(plain)).Limit(1).Find(t)
	now := time.Now().Unix()
	if t.Id == 0 || (t.ExpiresAt != 0 && t.ExpiresAt < now) {
		return nil
	}
	if now-t.LastUsedAt > 60 {
		DB.Model(&model.ApiToken{}).Where("id = ?", t.Id).UpdateColumn("last_used_at", now)
	}
	return t
}

func (s *ApiTokenService) List() (list []model.ApiToken) {
	DB.Order("id desc").Find(&list)
	return
}

func (s *ApiTokenService) Delete(id uint) error {
	return DB.Where("id = ?", id).Delete(&model.ApiToken{}).Error
}
