package model

// Setting is a console setting kept in the database, as JSON.
type Setting struct {
	IdModel
	Name  string `json:"name" gorm:"default:'';not null;uniqueIndex;size:64"`
	Value string `json:"-" gorm:"type:text;"`
	TimeModel
}

const (
	AlarmFromDevice = "device"
	AlarmFromServer = "server"
)

// Alarm is something worth a second look: a connection a device refused, or a
// failed sign-in here.
type Alarm struct {
	IdModel
	Source string `json:"source" gorm:"default:'';not null;index"`
	Typ    string `json:"typ" gorm:"default:'';not null;index"`
	PeerId string `json:"peer_id" gorm:"default:'';not null;index"`
	Ip     string `json:"ip" gorm:"default:'';not null;"`
	Info   string `json:"info" gorm:"type:text;"`
	TimeModel
}

type AlarmList struct {
	Alarms []*Alarm `json:"list"`
	Pagination
}

// ApiToken lets a script read from the console without a password. Only a hash
// of the token is stored.
type ApiToken struct {
	IdModel
	Name       string `json:"name" gorm:"default:'';not null;"`
	Hash       string `json:"-" gorm:"default:'';not null;index;size:64"`
	Prefix     string `json:"prefix" gorm:"default:'';not null;"`
	UserId     uint   `json:"user_id" gorm:"default:0;not null;"`
	ExpiresAt  int64  `json:"expires_at" gorm:"default:0;not null;"`
	LastUsedAt int64  `json:"last_used_at" gorm:"default:0;not null;"`
	TimeModel
}
