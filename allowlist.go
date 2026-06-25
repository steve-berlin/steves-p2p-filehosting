package main

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Allowlisting uses Ed25519. A recipient generates a keypair (`sfs keygen`) and
// sends the operator their public key; the operator registers it (`sfs allow
// add`). A share restricted with `--to` records the allowed public keys. To
// download, the recipient must sign a server-issued challenge with their private
// key — proving identity without ever transmitting the key. This is an access
// gate: the file is still end-to-end encrypted via the link fragment, so a
// leaked link is useless to anyone not holding a registered private key.

var (
	b64enc = base64.RawURLEncoding.EncodeToString
	b64dec = base64.RawURLEncoding.DecodeString
)

// ---- Recipient identity (Ed25519 private key file) -------------------------

// generateIdentity returns a fresh Ed25519 private key.
func generateIdentity() (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

// saveIdentity writes the 32-byte seed (base64) to path with 0600 perms.
func saveIdentity(path string, priv ed25519.PrivateKey) error {
	return os.WriteFile(path, []byte(b64enc(priv.Seed())+"\n"), 0o600)
}

// loadIdentity reads an identity file written by saveIdentity.
func loadIdentity(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := b64dec(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("sfs: %s is not a valid identity file", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// pubB64 returns the base64url public key for a private key.
func pubB64(priv ed25519.PrivateKey) string {
	return b64enc(priv.Public().(ed25519.PublicKey))
}

// validPubKey reports whether s decodes to a 32-byte Ed25519 public key.
func validPubKey(s string) bool {
	b, err := b64dec(s)
	return err == nil && len(b) == ed25519.PublicKeySize
}

// ---- Operator allowlist (data dir) -----------------------------------------

type allowFile struct {
	Entries map[string]string `json:"entries"` // name -> base64url public key
}

func (s *Store) loadAllow() (map[string]string, error) {
	m := map[string]string{}
	b, err := os.ReadFile(s.dir + "/allowlist.json")
	if errors.Is(err, os.ErrNotExist) || len(b) == 0 {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	var af allowFile
	if err := json.Unmarshal(b, &af); err != nil {
		return nil, err
	}
	if af.Entries != nil {
		m = af.Entries
	}
	return m, nil
}

// AllowAdd registers a recipient name -> public key.
func (s *Store) AllowAdd(name, pub string) error {
	if name == "" {
		return errors.New("recipient name is required")
	}
	if !validPubKey(pub) {
		return errors.New("invalid public key (expected base64url of 32 bytes)")
	}
	return s.withLock(true, func() error {
		m, err := s.loadAllow()
		if err != nil {
			return err
		}
		m[name] = pub
		return s.writeFile("allowlist.json", allowFile{Entries: m})
	})
}

// AllowRemove deletes a recipient from the allowlist.
func (s *Store) AllowRemove(name string) error {
	return s.withLock(true, func() error {
		m, err := s.loadAllow()
		if err != nil {
			return err
		}
		if _, ok := m[name]; !ok {
			return fmt.Errorf("no such recipient %q", name)
		}
		delete(m, name)
		return s.writeFile("allowlist.json", allowFile{Entries: m})
	})
}

// AllowList returns the recipient name -> public key map.
func (s *Store) AllowList() (map[string]string, error) {
	var out map[string]string
	err := s.withLock(false, func() error {
		m, err := s.loadAllow()
		out = m
		return err
	})
	return out, err
}

// ResolveRecipients turns a list of names and/or raw public keys into the set of
// public keys to record on a share.
func (s *Store) ResolveRecipients(specs []string) ([]string, error) {
	m, err := s.AllowList()
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var keys []string
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		pub, ok := m[spec]
		if !ok {
			if !validPubKey(spec) {
				return nil, fmt.Errorf("recipient %q is not in the allowlist and is not a valid public key", spec)
			}
			pub = spec
		}
		if !seen[pub] {
			seen[pub] = true
			keys = append(keys, pub)
		}
	}
	return keys, nil
}

// ---- Challenge / response --------------------------------------------------

const challengeTTL = 2 * time.Minute

// newServerSecret returns a random secret used to authenticate challenges
// statelessly (the server need not remember issued challenges).
func newServerSecret() ([]byte, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	return b, err
}

// makeChallenge issues a challenge bound to a share id. Format:
//
//	base64url(nonce) "." expiryUnix "." base64url(hmac)
//
// The recipient signs the raw nonce with their Ed25519 key.
func makeChallenge(secret []byte, id string, now time.Time) (string, error) {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	exp := now.Add(challengeTTL).Unix()
	mac := challengeMAC(secret, id, nonce, exp)
	return fmt.Sprintf("%s.%d.%s", b64enc(nonce), exp, b64enc(mac)), nil
}

// verifyChallenge checks a challenge token was issued by this server for id and
// has not expired, returning the nonce the recipient must have signed.
func verifyChallenge(secret []byte, id, token string, now time.Time) ([]byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed challenge")
	}
	nonce, err := b64dec(parts[0])
	if err != nil {
		return nil, errors.New("malformed challenge")
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return nil, errors.New("malformed challenge")
	}
	mac, err := b64dec(parts[2])
	if err != nil {
		return nil, errors.New("malformed challenge")
	}
	want := challengeMAC(secret, id, nonce, exp)
	if subtle.ConstantTimeCompare(mac, want) != 1 {
		return nil, errors.New("invalid challenge")
	}
	if now.Unix() > exp {
		return nil, errors.New("challenge expired")
	}
	return nonce, nil
}

func challengeMAC(secret []byte, id string, nonce []byte, exp int64) []byte {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(id))
	h.Write([]byte{0})
	h.Write(nonce)
	h.Write([]byte(strconv.FormatInt(exp, 10)))
	return h.Sum(nil)
}

// authorizeRecipient verifies that pubB64 is in the share's allowed set and that
// sig is a valid Ed25519 signature of nonce by that key.
func authorizeRecipient(recipients []string, pubB64Str string, nonce, sig []byte) bool {
	allowed := false
	for _, r := range recipients {
		if subtle.ConstantTimeCompare([]byte(r), []byte(pubB64Str)) == 1 {
			allowed = true
			break
		}
	}
	if !allowed {
		return false
	}
	pub, err := b64dec(pubB64Str)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), nonce, sig)
}

// signChallenge produces the recipient's signature over a challenge's nonce.
func signChallenge(priv ed25519.PrivateKey, challenge string) (pub string, sig string, err error) {
	parts := strings.Split(challenge, ".")
	if len(parts) != 3 {
		return "", "", errors.New("malformed challenge from server")
	}
	nonce, err := b64dec(parts[0])
	if err != nil {
		return "", "", errors.New("malformed challenge from server")
	}
	return pubB64(priv), b64enc(ed25519.Sign(priv, nonce)), nil
}
