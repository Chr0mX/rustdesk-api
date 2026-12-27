package service

import (
	"encoding/json"

	"github.com/lejianwen/rustdesk-api/v2/model"
)

type SettingService struct{}

// Load fills out from a stored setting and reports whether there was one.
func (s *SettingService) Load(name string, out any) bool {
	row := &model.Setting{}
	if err := DB.Where("name = ?", name).Limit(1).Find(row).Error; err != nil || row.Id == 0 {
		return false
	}
	return json.Unmarshal([]byte(row.Value), out) == nil
}

func (s *SettingService) Save(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	row := &model.Setting{}
	if err := DB.Where("name = ?", name).Limit(1).Find(row).Error; err != nil {
		return err
	}
	row.Name, row.Value = name, string(b)
	return DB.Save(row).Error
}
