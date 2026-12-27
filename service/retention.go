package service

import (
	"time"

	"github.com/lejianwen/rustdesk-api/v2/model"
)

const RetentionSettingName = "retention"

// Retention is how long logs are kept. 0 keeps them for good.
type Retention struct {
	Days int `json:"days"`
}

func (s *SettingService) Retention() Retention {
	r := Retention{}
	s.Load(RetentionSettingName, &r)
	return r
}

// Prune deletes log rows older than the retention period and says how many.
func (s *SettingService) Prune(now time.Time) int64 {
	days := s.Retention().Days
	if days <= 0 {
		return 0
	}
	cutoff := now.AddDate(0, 0, -days)
	var n int64
	for _, row := range []any{&model.LoginLog{}, &model.AuditConn{}, &model.AuditFile{}, &model.Alarm{}, &model.AdminActionLog{}} {
		res := DB.Where("created_at < ?", cutoff).Delete(row)
		if res.Error != nil {
			Logger.Warn("Could not prune old logs: ", res.Error)
		}
		n += res.RowsAffected
	}
	return n
}

// StartPruning prunes now and then every few hours for as long as the server runs.
func (s *SettingService) StartPruning() {
	go func() {
		for {
			if n := s.Prune(time.Now()); n > 0 {
				Logger.Info("Removed old log entries: ", n)
			}
			time.Sleep(6 * time.Hour)
		}
	}()
}
