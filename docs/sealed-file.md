# Sealed file format

A sealed file holds a secret that only Syn can unlock. It is one line of ASCII text:

```text
syn1.<header>.<key>.<data>
```

Each part is base64url without padding.

## Header

The header is a JSON object. Reject fields that are not listed here.

| Field | Value |
| --- | --- |
| `kid` | Which Syn public key sealed the file |
| `tenant` | Lofn tenant ID |
| `name` | Matches `[a-z0-9][a-z0-9-]{0,62}` |
| `as` | How the program receives the content: `env`, `file` or `stdin` |
| `variable` | Only for `file`: the environment variable that holds the file's path. Matches `[A-Za-z_][A-Za-z0-9_]*` |

The content is at most 64 KiB. For `env` it is UTF-8 text with one `NAME=value` per line, ending in LF or CRLF. Names follow the same rule as `variable`. Everything after the first `=` is the value, without quoting. Empty lines are ignored.

## Encryption

Both steps below authenticate the ASCII bytes `syn1.<header>`, using the encoded header exactly as it appears in the file. Changing any header field makes the file impossible to open.

1. Generate a random 32-byte key and a random 12-byte nonce.
2. Encrypt the content with AES-256-GCM, with `syn1.<header>` as additional data. `data` is the nonce, the ciphertext and the 16-byte tag, in that order.
3. Seal the 32-byte key to Syn's public key with HPKE (RFC 9180) in base mode: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM. `info` is `syn1.<header>` and the additional data is empty. `key` is the 32-byte encapsulated key followed by the 48-byte ciphertext.

Public and private keys are 32 raw X25519 bytes, written as base64url without padding.

## Registration

The format does not show who sealed a file, and anyone with the public key can make one. Syn therefore opens only registered files. After sealing, send `header` and `key` to Syn with the machine's Lofn token for Syn's URL, and keep the file only if Syn answers 200:

```text
POST /v1/files
Authorization: Bearer <token>

{"header": "<header>", "key": "<key>"}
```

Syn stores the SHA-256 of `syn1.<header>.<key>` for the tenant. Registering the same file again is fine. Never send `data`.

## Test vector

[sealed-file.json](sealed-file.json) has a key pair, a header, the content and a sealed file. The key pair is public, so never use it for a real secret. Sealing is random, so test an implementation by opening this file and by having Syn's Go code open yours.
