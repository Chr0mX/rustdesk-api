package service

import (
	"net/http"

	"github.com/lejianwen/rustdesk-api/v2/model"
	"github.com/lejianwen/rustdesk-api/v2/utils"
	"gorm.io/gorm"
)

// RedactAdminActionDetail returns a request body with its secrets removed.
func RedactAdminActionDetail(module, method, body string) string {
	// Setting a custom key sends the private key as a bare string, so there is
	// no field name to recognise it by.
	if module == "keypair" && method == http.MethodPut && body != "" {
		return `"***"`
	}
	return utils.RedactSecrets(body)
}

type AdminActionLogService struct {
}

func (s *AdminActionLogService) List(page, pageSize uint, where func(tx *gorm.DB)) (res *model.AdminActionLogList) {
	res = &model.AdminActionLogList{}
	res.Page = int64(page)
	res.PageSize = int64(pageSize)
	tx := DB.Model(&model.AdminActionLog{})
	if where != nil {
		where(tx)
	}
	tx.Count(&res.Total)
	tx.Scopes(Paginate(page, pageSize))
	tx.Find(&res.AdminActionLogs)
	return
}

func (s *AdminActionLogService) Create(u *model.AdminActionLog) error {
	return DB.Create(u).Error
}

func (s *AdminActionLogService) InfoById(id uint) (res *model.AdminActionLog) {
	res = &model.AdminActionLog{}
	DB.Where("id = ?", id).First(res)
	return
}

func (s *AdminActionLogService) Delete(u *model.AdminActionLog) error {
	return DB.Delete(u).Error
}

func (s *AdminActionLogService) BatchDelete(ids []uint) error {
	return DB.Where("id in (?)", ids).Delete(&model.AdminActionLog{}).Error
}

// ScrubSecrets redacts secrets that earlier versions stored in the log and
// returns how many rows it changed.
func (s *AdminActionLogService) ScrubSecrets() (int, error) {
	changed := 0
	var rows []model.AdminActionLog
	res := DB.Where("detail <> ''").FindInBatches(&rows, 500, func(_ *gorm.DB, _ int) error {
		for _, row := range rows {
			detail := RedactAdminActionDetail(row.Module, row.Method, row.Detail)
			if detail == row.Detail {
				continue
			}
			err := DB.Model(&model.AdminActionLog{}).Where("id = ?", row.Id).UpdateColumn("detail", detail).Error
			if err != nil {
				return err
			}
			changed++
		}
		return nil
	})
	return changed, res.Error
}
