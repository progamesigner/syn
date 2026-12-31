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
	c, err := LoadServer(write(t, example))
	if err != nil || c.PrivateKey != jwk || c.Sealing.PrivateKey != "12345" || c.Sealing.KID != "2026" || c.Telegram.ChatID != -1001234567890 || c.Targets[0].Name != "example" {
		t.Fatalf("%+v: %v", c, err)
	}
	for name, change := range map[string][2]string{
		"unknown key":    {"issuer:", "isuer:"},
		"unset variable": {"${SYN_SEALING_KEY}", "${SYN_TEST_UNSET}"},
		"no issuer":      {"https://auth.example.org", `""`},
		"no tenant":      {"ten_example", `""`},
		"no cluster":     {"name: example", `name: ""`},
		"chat name":      {"-1001234567890", "'@group'"},
		"zero chat":      {"-1001234567890", "0"},
		"user is a chat": {"4242", "-4242"},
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

func TestWorkstation(t *testing.T) {
	const text = "url: https://syn.example.org\npublic_key: key\nkid: a\ntenant: ten_example\nfetch: [cat]\n"
	if c, err := LoadWorkstation(write(t, text)); err != nil || c.Fetch[0] != "cat" {
		t.Fatal(err)
	}
	if _, err := LoadWorkstation(write(t, strings.Replace(text, "fetch: [cat]\n", "", 1))); err == nil {
		t.Fatal("accepted a missing fetch command")
	}
}
