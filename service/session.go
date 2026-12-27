package service

import (
	"time"

	"github.com/lejianwen/rustdesk-api/v2/model"
)

// Session is a live token with the sign-in that created it, when known.
type Session struct {
	Token model.UserToken
	Log   model.LoginLog
}

// ActiveSessions returns a user's unexpired tokens, newest first.
func (us *UserService) ActiveSessions(userId uint, now int64) []Session {
	var tokens []model.UserToken
	DB.Where("user_id = ? and expired_at > ?", userId, now).Order("id desc").Find(&tokens)
	var logs []model.LoginLog
	DB.Where("user_id = ?", userId).Order("id desc").Limit(1000).Find(&logs)

	sessions := make([]Session, 0, len(tokens))
	for _, t := range tokens {
		sessions = append(sessions, Session{Token: t, Log: loginFor(t, logs)})
	}
	return sessions
}

// loginFor finds the sign-in behind a token. Rows written by earlier versions
// stored the user's id as user_token_id, so the times have to agree as well;
// failing that, an app's device uuid identifies it.
func loginFor(t model.UserToken, logs []model.LoginLog) model.LoginLog {
	near := func(l model.LoginLog) bool {
		d := time.Time(l.CreatedAt).Sub(time.Time(t.CreatedAt))
		return d > -time.Minute && d < time.Minute
	}
	for _, l := range logs {
		if l.UserTokenId == t.Id && near(l) {
			return l
		}
	}
	for _, l := range logs {
		if t.DeviceUuid != "" && l.Uuid == t.DeviceUuid {
			return l
		}
	}
	for _, l := range logs {
		if near(l) {
			return l
		}
	}
	return model.LoginLog{}
}
