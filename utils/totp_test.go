package utils

import (
	"testing"
	"time"
)

func TestTOTPMatchesRFC6238(t *testing.T) {
	// The RFC's SHA1 secret "12345678901234567890", last six digits of its table.
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 20000000000: "353130"} {
		got, err := TOTPCode(secret, unix/30)
		if err != nil || got != want {
			t.Errorf("t=%d: got %s (%v), want %s", unix, got, err, want)
		}
	}
}

func TestVerifyTOTPWindowAndReplay(t *testing.T) {
	secret, err := NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	step := now.Unix() / 30
	for offset, ok := range map[int64]bool{-2: false, -1: true, 0: true, 1: true, 2: false} {
		code, _ := TOTPCode(secret, step+offset)
		if _, got := VerifyTOTP(secret, code, now, 0); got != ok {
			t.Errorf("offset %d: got %v", offset, got)
		}
	}
	code, _ := TOTPCode(secret, step)
	used, ok := VerifyTOTP(secret, code[:3]+" "+code[3:], now, 0)
	if !ok {
		t.Fatal("a code typed with a space should pass")
	}
	if _, ok := VerifyTOTP(secret, code, now, used); ok {
		t.Error("the same code must not work twice")
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, hashes, err := NewRecoveryCodes(8)
	if err != nil || len(codes) != 8 || len(hashes) != 8 {
		t.Fatal(codes, err)
	}
	if HashRecoveryCode(" "+codes[0][:5]+codes[0][6:]+" ") != hashes[0] {
		t.Error("spaces and dashes should not matter")
	}
}
