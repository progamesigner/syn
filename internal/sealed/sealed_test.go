package sealed

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestVector(t *testing.T) {
	raw, err := os.ReadFile("../../docs/sealed-file.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		PrivateKey string `json:"private_key"`
		PublicKey  string `json:"public_key"`
		Header     Header `json:"header"`
		Content    string `json:"content"`
		Sealed     string `json:"sealed"`
	}
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	k, err := ParsePrivateKey(v.PrivateKey)
	if err != nil || EncodePublicKey(k.PublicKey()) != v.PublicKey {
		t.Fatalf("wrong key pair: %v", err)
	}
	f, err := Parse(v.Sealed)
	if err != nil || f.Header != v.Header {
		t.Fatalf("%+v: %v", f.Header, err)
	}
	key, err := UnwrapKey(k, HeaderInfo(f.RawHeader), f.Key)
	if err != nil {
		t.Fatal(err)
	}
	if content, err := f.Open(key); err != nil || string(content) != v.Content {
		t.Fatalf("%q: %v", content, err)
	}
}

func TestChangedHeader(t *testing.T) {
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	h := Header{KID: "a", Tenant: "tenant", Name: "github", As: "env"}
	text, err := Seal(k.PublicKey(), h, []byte("TOKEN=value\n"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	key, err := UnwrapKey(k, HeaderInfo(f.RawHeader), f.Key)
	if err != nil {
		t.Fatal(err)
	}
	for field, value := range map[string]string{"tenant": "tenant", "name": "github", "as": "env"} {
		raw, _ := encoding.DecodeString(f.RawHeader)
		changed := strings.Replace(string(raw), `"`+field+`":"`+value+`"`, `"`+field+`":"`+map[string]string{"tenant": "other", "name": "gitlab", "as": "stdin"}[field]+`"`, 1)
		forged := f
		forged.RawHeader = encoding.EncodeToString([]byte(changed))
		if _, err := ParseHeader(forged.RawHeader); err != nil || changed == string(raw) {
			t.Fatalf("%s: %v", changed, err)
		}
		if _, err := UnwrapKey(k, HeaderInfo(forged.RawHeader), f.Key); err == nil {
			t.Errorf("opened the key with another %s", field)
		}
		if _, err := forged.Open(key); err == nil {
			t.Errorf("opened the content with another %s", field)
		}
	}
}

func TestSealRejects(t *testing.T) {
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	ok := Header{KID: "a", Tenant: "tenant", Name: "github", As: "stdin"}
	if _, err := Seal(k.PublicKey(), ok, make([]byte, MaxContent)); err != nil {
		t.Fatal(err)
	}
	if _, err := Seal(k.PublicKey(), ok, make([]byte, MaxContent+1)); err == nil {
		t.Error("sealed more than 64 KiB")
	}
	for _, h := range []Header{
		{KID: "a", Tenant: "tenant", Name: "aws/readonly", As: "stdin"},
		{KID: "a", Tenant: "tenant", Name: "github", As: "file"},
		{KID: "a", Tenant: "tenant", Name: "github", As: "stdin", Variable: "X"},
		{KID: "a", Tenant: "tenant", Name: "github", As: "env"},
	} {
		if _, err := Seal(k.PublicKey(), h, []byte("not a variable")); err == nil || strings.Contains(err.Error(), "not a variable") {
			t.Errorf("%+v: %v", h, err)
		}
	}
}
