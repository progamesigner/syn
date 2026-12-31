package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, text string) string {
	path := filepath.Join(t.TempDir(), "syn.yaml")
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestServer(t *testing.T) {
	raw, err := os.ReadFile("../../syn.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	example := string(raw)
	// Expanded values stay text, even when they look like YAML.
	jwk := "{\"kty\": \"EC\"}\nroles: [x]"
	t.Setenv("SYN_PRIVATE_KEY", jwk)
	t.Setenv("SYN_DATABASE_URL", "postgres://db.example.org/syn")
	t.Setenv("SYN_SEALING_KEY", "12345")
	t.Setenv("TELEGRAM_CHAT_ID", "-1001234567890")
	t.Setenv("TELEGRAM_USER_ID", "4242")
	c, err := LoadServer(write(t, example))
	if err != nil || c.PrivateKey != jwk || c.Sealing.PrivateKey != "12345" || c.Sealing.KID != "2026" || c.Telegram.ChatID != -1001234567890 || c.Telegram.UserID != 4242 || c.Targets[0].Name != "example" {
		t.Fatalf("%+v: %v", c, err)
	}
	for _, digits := range []string{"0123", "08", "0x10", "1_000", "1e3", "+5", "-0", "12345678901234567890123", "null", "true", " 7 "} {
		t.Setenv("SYN_SEALING_KEY", digits)
		if c, err := LoadServer(write(t, example)); err != nil || c.Sealing.PrivateKey != digits {
			t.Errorf("%q became %q: %v", digits, c.Sealing.PrivateKey, err)
		}
	}
	for version, want := range map[string]string{"": "(none)", "version: 2\nnewer: x\n": "2"} {
		_, err := LoadServer(write(t, strings.Replace(example, "version: 1\n", version, 1)))
		if err == nil || !strings.HasSuffix(err.Error(), "syn.yaml: unsupported config version "+want+"; expected 1") {
			t.Errorf("version %s: %v", want, err)
		}
	}
	for name, change := range map[string][2]string{
		"unknown key":    {"issuer:", "isuer:"},
		"unset variable": {"${SYN_SEALING_KEY}", "${SYN_TEST_UNSET}"},
		"no issuer":      {"https://auth.example.org", `""`},
		"no tenant":      {"ten_example", `""`},
		"no cluster":     {"name: example", `name: ""`},
		"chat name":      {"${TELEGRAM_CHAT_ID}", "'@group'"},
		"zero chat":      {"${TELEGRAM_CHAT_ID}", "0"},
		"user is a chat": {"${TELEGRAM_USER_ID}", "-4242"},
		"bad namespace":  {"namespace: default\n  roles", "namespace: a b\n  roles"},
		"unknown role":   {"[user, operator]", "[admin]"},
		"other kind":     {"kind: kubernetes", "kind: aws"},
	} {
		text := strings.Replace(example, change[0], change[1], 1)
		if _, err := LoadServer(write(t, text)); err == nil || text == example {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTenants(t *testing.T) {
	const text = `version: 1
url: https://syn.example.org
issuer: https://auth.example.org
private_key: key
database_url: postgres://db.example.org/syn
tls: {cert_file: crt, key_file: key}
telegram: {token_file: token}
sealing: {kid: "1", private_key: key}
token_issuer: https://id.example.org
tenants:
- {id: a, chat_id: -1, user_id: 1, signing_keys: [key]}
- {id: b, chat_id: -2, user_id: 2, signing_keys: [key]}
targets:
- {tenant: a, kind: kubernetes, name: home, credential: service_account, roles: [user]}
- {tenant: b, kind: kubernetes, name: remote, credential: signed, roles: [user]}
`
	if c, err := LoadServer(write(t, text)); err != nil || len(c.Tenants) != 2 || c.Targets[1].Credential != "signed" {
		t.Fatalf("%+v: %v", c, err)
	}
	for name, change := range map[string][2]string{
		"no credential":        {"credential: signed, ", ""},
		"two service accounts": {"credential: signed", "credential: service_account"},
		"unknown credential":   {"credential: signed", "credential: other"},
		"unknown tenant":       {"tenant: b", "tenant: c"},
		"no signing key":       {"user_id: 2, signing_keys: [key]", "user_id: 2"},
		"no token issuer":      {"token_issuer: https://id.example.org\n", ""},
		"no approver":          {"user_id: 2", "user_id: 0"},
		"two approvers":        {"token_file: token", "token_file: token, chat_id: -1, user_id: 1"},
	} {
		changed := strings.Replace(text, change[0], change[1], 1)
		if _, err := LoadServer(write(t, changed)); err == nil || changed == text {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWorkstation(t *testing.T) {
	const text = "version: 1\nurl: https://syn.example.org\npublic_key: key\nkid: a\ntenant: ten_example\nfetch: [cat]\n"
	if c, err := LoadWorkstation(write(t, text)); err != nil || c.Fetch[0] != "cat" {
		t.Fatal(err)
	}
	if _, err := LoadWorkstation(write(t, strings.Replace(text, "fetch: [cat]\n", "", 1))); err == nil {
		t.Fatal("accepted a missing fetch command")
	}
	for _, version := range []string{"", "version: 2\n"} {
		if _, err := LoadWorkstation(write(t, strings.Replace(text, "version: 1\n", version, 1))); err == nil || !strings.Contains(err.Error(), "unsupported config version") {
			t.Errorf("%q: %v", version, err)
		}
	}
	if _, err := LoadWorkstation(write(t, "")); err == nil || !strings.Contains(err.Error(), "unsupported config version (none)") {
		t.Errorf("empty file: %v", err)
	}
}
