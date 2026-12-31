// Package sealed implements the sealed file format in docs/sealed-file.md.
package sealed

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
)

const (
	prefix     = "syn1."
	MaxContent = 64 << 10
)

var (
	encoding = base64.RawURLEncoding.Strict()
	name     = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,62}$")
	variable = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]*$")
)

type Header struct {
	KID      string `json:"kid"`
	Tenant   string `json:"tenant"`
	Name     string `json:"name"`
	As       string `json:"as"`
	Variable string `json:"variable,omitempty"`
}

// File is a parsed sealed file. RawHeader and Key are the parts that Syn needs to unlock it.
type File struct {
	Header
	RawHeader, Key string
	data           []byte
}

func ValidName(s string) bool { return name.MatchString(s) }

func NewKey() (hpke.PrivateKey, error) { return hpke.DHKEM(ecdh.X25519()).GenerateKey() }

func EncodePublicKey(k hpke.PublicKey) string { return encoding.EncodeToString(k.Bytes()) }

func ParsePublicKey(s string) (hpke.PublicKey, error) {
	raw, err := encoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("invalid public key")
	}
	return hpke.DHKEM(ecdh.X25519()).NewPublicKey(raw)
}

func ParsePrivateKey(s string) (hpke.PrivateKey, error) {
	raw, err := encoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("invalid private key")
	}
	return hpke.DHKEM(ecdh.X25519()).NewPrivateKey(raw)
}

func Seal(to hpke.PublicKey, h Header, content []byte) (string, error) {
	if len(content) > MaxContent {
		return "", errors.New("content is larger than 64 KiB")
	}
	if h.As == "env" {
		if _, err := Variables(content); err != nil {
			return "", err
		}
	}
	raw, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	header := encoding.EncodeToString(raw)
	if _, err = ParseHeader(header); err != nil {
		return "", err
	}
	key := make([]byte, 32)
	rand.Read(key)
	wrapped, err := WrapKey(to, HeaderInfo(header), key)
	if err != nil {
		return "", err
	}
	aead, err := newAEAD(key)
	if err != nil {
		return "", err
	}
	data := aead.Seal(nil, nil, content, HeaderInfo(header))
	return prefix + header + "." + wrapped + "." + encoding.EncodeToString(data), nil
}

func Parse(s string) (File, error) {
	rest, ok := strings.CutPrefix(s, prefix)
	parts := strings.Split(rest, ".")
	if !ok || len(parts) != 3 {
		return File{}, errors.New("not a sealed file")
	}
	h, err := ParseHeader(parts[0])
	if err != nil {
		return File{}, err
	}
	data, err := encoding.DecodeString(parts[2])
	if err != nil {
		return File{}, errors.New("invalid sealed data")
	}
	return File{h, parts[0], parts[1], data}, nil
}

func ParseHeader(part string) (Header, error) {
	var h Header
	raw, err := encoding.DecodeString(part)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err != nil || dec.Decode(&h) != nil || dec.Decode(new(any)) != io.EOF || h.KID == "" || h.Tenant == "" || !ValidName(h.Name) {
		return Header{}, errors.New("invalid sealed header")
	}
	switch {
	case h.As == "file" && variable.MatchString(h.Variable), (h.As == "env" || h.As == "stdin") && h.Variable == "":
		return h, nil
	}
	return Header{}, errors.New("invalid sealed header")
}

// Open decrypts the content with the key that Syn returned.
func (f File) Open(key []byte) ([]byte, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nil, f.data, HeaderInfo(f.RawHeader))
}

// newAEAD puts the 12-byte nonce in front of the ciphertext.
func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// HeaderInfo binds a key to the header it was sealed with.
func HeaderInfo(header string) []byte { return []byte(prefix + header) }

// Digest identifies a sealed file by the parts that Syn sees.
func Digest(header, key string) [32]byte { return sha256.Sum256([]byte(prefix + header + "." + key)) }

// RequestInfo binds a key to the request that unlocked it.
func RequestInfo(id string) []byte { return []byte(prefix + "request." + id) }

func WrapKey(to hpke.PublicKey, info, key []byte) (string, error) {
	out, err := hpke.Seal(to, hpke.HKDFSHA256(), hpke.AES256GCM(), info, key)
	return encoding.EncodeToString(out), err
}

func UnwrapKey(k hpke.PrivateKey, info []byte, part string) ([]byte, error) {
	raw, err := encoding.DecodeString(part)
	if err != nil {
		return nil, errors.New("invalid sealed key")
	}
	key, err := hpke.Open(k, hpke.HKDFSHA256(), hpke.AES256GCM(), info, raw)
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errors.New("invalid sealed key")
	}
	return key, nil
}

// Variables splits NAME=value lines. Its errors never repeat the content.
func Variables(content []byte) ([]string, error) {
	var out []string
	for line := range strings.Lines(string(content)) {
		if rest, ok := strings.CutSuffix(line, "\n"); ok {
			line = strings.TrimSuffix(rest, "\r")
		}
		if line == "" {
			continue
		}
		n, _, ok := strings.Cut(line, "=")
		if !ok || !variable.MatchString(n) || strings.Contains(line, "\x00") {
			return nil, errors.New("expected NAME=value lines")
		}
		out = append(out, line)
	}
	if len(out) == 0 {
		return nil, errors.New("expected NAME=value lines")
	}
	return out, nil
}
