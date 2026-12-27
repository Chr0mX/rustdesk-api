package utils

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

const redacted = "***"

// secretName matches field names whose values must never be stored: password,
// old_password, new_password, client_secret, token, hash, private_key, ...
var secretName = regexp.MustCompile(`(?i)pass|pwd|secret|token|hash|pri_?key|private_?key`)

// secretPair finds such a field in text that is not valid JSON, for example an
// old log row that was cut off in the middle.
var secretPair = regexp.MustCompile(`(?i)("([^"\\]*(?:pass|pwd|secret|token|hash|pri_?key|private_?key)[^"\\]*)"\s*:\s*)"((?:\\.|[^"\\])*)("|\\?$)`)

func isSecretName(name string) bool {
	// "code" is a one-time or recovery code. password_type only says "once" or
	// "fixed".
	return strings.EqualFold(name, "code") ||
		secretName.MatchString(name) && !strings.EqualFold(name, "password_type")
}

// RedactSecrets replaces the values of secret fields in a request body. The
// body comes back unchanged, byte for byte, when there is nothing to hide.
func RedactSecrets(body string) string {
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil || dec.More() {
		return redactText(body)
	}
	if !redactValue(v) {
		return body
	}
	out := &bytes.Buffer{}
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return redactText(body)
	}
	return strings.TrimSuffix(out.String(), "\n")
}

// redactValue hides secrets in place and reports whether it changed anything.
func redactValue(v any) bool {
	changed := false
	switch t := v.(type) {
	case map[string]any:
		for name, val := range t {
			if !isSecretName(name) {
				changed = redactValue(val) || changed
				continue
			}
			switch s := val.(type) {
			case nil, bool:
				continue
			case string:
				if s == "" || s == redacted {
					continue
				}
			}
			t[name] = redacted
			changed = true
		}
	case []any:
		for _, item := range t {
			changed = redactValue(item) || changed
		}
	}
	return changed
}

func redactText(body string) string {
	return secretPair.ReplaceAllStringFunc(body, func(pair string) string {
		m := secretPair.FindStringSubmatch(pair)
		if !isSecretName(m[2]) || m[3] == "" || m[3] == redacted {
			return pair
		}
		return m[1] + `"` + redacted + `"`
	})
}
