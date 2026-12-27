package service

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/lejianwen/rustdesk-api/v2/model"
	"github.com/lejianwen/rustdesk-api/v2/utils"
)

const (
	tfaChallengeTTL    = 5 * time.Minute
	tfaSetupTTL        = 10 * time.Minute
	tfaChallengeTries  = 5
	tfaUserTries       = 10
	tfaUserLockout     = 15 * time.Minute
	tfaRecoveryCodes   = 8
	tfaPendingCapacity = 1000
)

var (
	ErrTfaExpired = errors.New("TfaExpired")
	ErrTfaCode    = errors.New("TfaCodeError")
	ErrTfaLocked  = errors.New("TfaLocked")
)

type tfaPending struct {
	userId  uint
	secret  string // only while setting up
	expires time.Time
	tries   int
}

type tfaFailures struct {
	count int
	since time.Time
}

// TfaService keeps half-finished sign-ins and setups in memory: they are short
// lived, and a restart only means starting that step again.
type TfaService struct {
	mu         sync.Mutex
	challenges map[string]*tfaPending
	setups     map[uint]*tfaPending
	failures   map[uint]*tfaFailures
}

func (s *TfaService) Enabled(u *model.User) bool {
	return u != nil && u.TotpSecret != ""
}

func (s *TfaService) RecoveryLeft(u *model.User) int {
	if u.TotpRecovery == "" {
		return 0
	}
	return len(strings.Split(u.TotpRecovery, ","))
}

// init must be called with the lock held.
func (s *TfaService) init() {
	if s.challenges == nil {
		s.challenges = map[string]*tfaPending{}
		s.setups = map[uint]*tfaPending{}
		s.failures = map[uint]*tfaFailures{}
	}
}

// Challenge records that the password was right and a code is now needed.
func (s *TfaService) Challenge(userId uint) (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	now := time.Now()
	for k, c := range s.challenges {
		if now.After(c.expires) || len(s.challenges) >= tfaPendingCapacity {
			delete(s.challenges, k)
		}
	}
	s.challenges[id] = &tfaPending{userId: userId, expires: now.Add(tfaChallengeTTL)}
	return id, nil
}

func (s *TfaService) locked(userId uint) bool {
	f := s.failures[userId]
	if f == nil {
		return false
	}
	if time.Since(f.since) > tfaUserLockout {
		delete(s.failures, userId)
		return false
	}
	return f.count >= tfaUserTries
}

func (s *TfaService) failed(userId uint) {
	f := s.failures[userId]
	if f == nil {
		f = &tfaFailures{since: time.Now()}
		s.failures[userId] = f
	}
	f.count++
}

// Account names whose sign-in a challenge belongs to, or "".
func (s *TfaService) Account(challenge string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	if c := s.challenges[challenge]; c != nil {
		return AllService.UserService.InfoById(c.userId).Username
	}
	return ""
}

// Complete finishes a sign-in with an authenticator or recovery code.
func (s *TfaService) Complete(challenge, code string) (*model.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()

	c := s.challenges[challenge]
	if c == nil || time.Now().After(c.expires) {
		delete(s.challenges, challenge)
		return nil, ErrTfaExpired
	}
	u := AllService.UserService.InfoById(c.userId)
	if u.Id == 0 || !s.Enabled(u) {
		delete(s.challenges, challenge)
		return nil, ErrTfaExpired
	}
	if err := s.check(u, code); err != nil {
		if c.tries++; c.tries >= tfaChallengeTries {
			delete(s.challenges, challenge)
		}
		return nil, err
	}
	delete(s.challenges, challenge)
	return u, nil
}

// Check verifies a code for a signed-in user, e.g. before turning 2FA off.
func (s *TfaService) Check(u *model.User, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	return s.check(u, code)
}

// check must be called with the lock held. A code is consumed when it passes.
func (s *TfaService) check(u *model.User, code string) error {
	if s.locked(u.Id) {
		return ErrTfaLocked
	}
	if step, ok := utils.VerifyTOTP(u.TotpSecret, code, time.Now(), u.TotpLastStep); ok {
		if err := DB.Model(&model.User{}).Where("id = ?", u.Id).UpdateColumn("totp_last_step", step).Error; err != nil {
			return err
		}
		u.TotpLastStep = step
		delete(s.failures, u.Id)
		return nil
	}
	if u.TotpRecovery != "" {
		want := utils.HashRecoveryCode(code)
		hashes := strings.Split(u.TotpRecovery, ",")
		for i, h := range hashes {
			if h != want {
				continue
			}
			rest := strings.Join(append(hashes[:i:i], hashes[i+1:]...), ",")
			if err := DB.Model(&model.User{}).Where("id = ?", u.Id).UpdateColumn("totp_recovery", rest).Error; err != nil {
				return err
			}
			u.TotpRecovery = rest
			delete(s.failures, u.Id)
			return nil
		}
	}
	s.failed(u.Id)
	return ErrTfaCode
}

// Setup proposes a secret. Nothing is saved until Enable proves that the
// authenticator app has it.
func (s *TfaService) Setup(u *model.User, issuer string) (secret, uri string, err error) {
	secret, err = utils.NewTOTPSecret()
	if err != nil {
		return "", "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	s.setups[u.Id] = &tfaPending{userId: u.Id, secret: secret, expires: time.Now().Add(tfaSetupTTL)}
	return secret, utils.TOTPURI(issuer, u.Username, secret), nil
}

// Enable turns 2FA on and returns the recovery codes, which are shown once.
func (s *TfaService) Enable(u *model.User, code string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()

	p := s.setups[u.Id]
	if p == nil || time.Now().After(p.expires) {
		delete(s.setups, u.Id)
		return nil, ErrTfaExpired
	}
	step, ok := utils.VerifyTOTP(p.secret, code, time.Now(), 0)
	if !ok {
		return nil, ErrTfaCode
	}
	codes, hashes, err := utils.NewRecoveryCodes(tfaRecoveryCodes)
	if err != nil {
		return nil, err
	}
	err = DB.Model(&model.User{}).Where("id = ?", u.Id).UpdateColumns(map[string]interface{}{
		"totp_secret": p.secret, "totp_last_step": step, "totp_recovery": strings.Join(hashes, ","),
	}).Error
	if err != nil {
		return nil, err
	}
	delete(s.setups, u.Id)
	delete(s.failures, u.Id)
	return codes, nil
}

// Disable removes a user's second factor.
func (s *TfaService) Disable(userId uint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	delete(s.failures, userId)
	return DB.Model(&model.User{}).Where("id = ?", userId).UpdateColumns(map[string]interface{}{
		"totp_secret": "", "totp_last_step": 0, "totp_recovery": "",
	}).Error
}
