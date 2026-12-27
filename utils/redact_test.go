package utils

import (
	"strings"
	"testing"
)

func TestRedactSecrets(t *testing.T) {
	cases := map[string]string{
		"change own password": `{"old_password":"S3cret-a","new_password":"S3cret-b"}`,
		"escaped quote":       `{"password":"S3cret\"S3cret-tail"}`,
		"numeric password":    `{"password":98765432}`,
		"oauth secret":        `{"client_id":"abc","client_secret":"S3cret-c"}`,
		"recovery code":       `{"password":"S3cret-h","code":"S3cret-i"}`,
		"nested device hash":  `{"list":[{"id":"1","hash":"S3cret-d"}]}`,
		"cut off":             `{"username":"admin","new_password":"S3cret-e`,
		"cut off after slash": `{"password":"S3cret-f\`,
		"cut off later":       `{"password":"S3cret-g","note":"abc`,
	}
	for name, body := range cases {
		got := RedactSecrets(body)
		if strings.Contains(got, "S3cret") || strings.Contains(got, "98765432") || !strings.Contains(got, `"***"`) {
			t.Errorf("%s: %s", name, got)
		}
		if again := RedactSecrets(got); again != got {
			t.Errorf("%s: not stable: %s -> %s", name, got, again)
		}
	}
}

func TestRedactSecretsLeavesTheRest(t *testing.T) {
	for _, body := range []string{
		``,
		`{"b":1,"a":"<x>"}`,
		`{"password":""}`,
		`{"password_type":"once"}`,
		`{"id":1234567890123456789,"hash":""}`,
		`{"disable_pwd":true}`,
		`not json`,
		`{"name":"cut off`,
	} {
		if got := RedactSecrets(body); got != body {
			t.Errorf("%q changed to %q", body, got)
		}
	}
	got := RedactSecrets(`{"id":1234567890123456789,"url":"a?x=1&y=2","password":"p"}`)
	if !strings.Contains(got, "1234567890123456789") || !strings.Contains(got, "x=1&y=2") {
		t.Errorf("other values altered: %s", got)
	}
}
