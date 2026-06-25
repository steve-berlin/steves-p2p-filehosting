package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"
)

// Share is the server-side record for one published file. The decryption key is
// deliberately absent: it exists only in the link fragment handed to the
// recipient, so the server holds ciphertext it cannot itself decrypt.
type Share struct {
	ID           string    `json:"id"`
	Token        string    `json:"token"`
	Filename     string    `json:"filename"`
	ContentType  string    `json:"contentType"`
	Size         int64     `json:"size"` // ciphertext size on disk
	ExpiresAt    time.Time `json:"expiresAt"`
	MaxDownloads int       `json:"maxDownloads"` // 0 = unlimited
	Downloads    int       `json:"downloads"`
	CreatedAt    time.Time `json:"createdAt"`
	// Recipients, when non-empty, restricts the share to holders of these
	// base64url Ed25519 public keys (challenge-response on download).
	Recipients []string `json:"recipients,omitempty"`
}

func (s *Share) restricted() bool { return len(s.Recipients) > 0 }

func (s *Share) expired(now time.Time) bool {
	return !s.ExpiresAt.IsZero() && now.After(s.ExpiresAt)
}

func (s *Share) exhausted() bool {
	return s.MaxDownloads > 0 && s.Downloads >= s.MaxDownloads
}

// Config is the small persisted settings file. BaseURL is the public origin
// links are built against (set by `serve --public`, read by `add`).
type Config struct {
	BaseURL string `json:"baseURL"`
}

var (
	errNotFound = errors.New("share not found")
	errGone     = errors.New("share is expired or fully consumed")
	errBadToken = errors.New("invalid token")
)

// Store is the on-disk state for a data directory. Because `serve`, `add`, and
// `rm` run as separate processes, the manifest is never cached in memory: every
// operation re-reads it from disk under an advisory file lock, so a long-running
// server always sees shares added by another invocation, and concurrent writers
// can't clobber each other.
type Store struct {
	dir string
	mu  sync.Mutex // serializes operations within one process
}

func openStore(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir}, nil
}

func (s *Store) manifestPath() string { return filepath.Join(s.dir, "manifest.json") }
func (s *Store) lockPath() string     { return filepath.Join(s.dir, ".lock") }
func (s *Store) blobPath(id string) string {
	return filepath.Join(s.dir, "blobs", id)
}

// withLock runs fn while holding an advisory POSIX lock on the data dir, so
// concurrent sfs processes serialize manifest reads/writes. A shared lock is
// taken for read-only work, an exclusive lock for mutations.
func (s *Store) withLock(exclusive bool, fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.lockPath(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		return err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}

// load reads the manifest from disk into a fresh map.
func (s *Store) load() (map[string]*Share, error) {
	shares := map[string]*Share{}
	b, err := os.ReadFile(s.manifestPath())
	if errors.Is(err, os.ErrNotExist) || len(b) == 0 {
		return shares, nil
	}
	if err != nil {
		return nil, err
	}
	var wrap struct {
		Shares map[string]*Share `json:"shares"`
	}
	if err := json.Unmarshal(b, &wrap); err != nil {
		return nil, err
	}
	if wrap.Shares != nil {
		shares = wrap.Shares
	}
	return shares, nil
}

// save atomically replaces the manifest.
func (s *Store) save(shares map[string]*Share) error {
	return s.writeFile("manifest.json", struct {
		Shares map[string]*Share `json:"shares"`
	}{shares})
}

// writeFile atomically replaces name with the JSON encoding of v.
func (s *Store) writeFile(name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.dir, name+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.dir, name))
}

// BaseURL returns the configured public origin (no trailing slash).
func (s *Store) BaseURL() string {
	var cfg Config
	s.withLock(false, func() error {
		b, err := os.ReadFile(filepath.Join(s.dir, "config.json"))
		if err == nil && len(b) > 0 {
			json.Unmarshal(b, &cfg)
		}
		return nil
	})
	return cfg.BaseURL
}

// SetBaseURL persists the public origin used to build links.
func (s *Store) SetBaseURL(u string) error {
	return s.withLock(true, func() error {
		return s.writeFile("config.json", Config{BaseURL: u})
	})
}

// Add records a new share. The caller has already written the ciphertext blob.
func (s *Store) Add(sh *Share) error {
	return s.withLock(true, func() error {
		shares, err := s.load()
		if err != nil {
			return err
		}
		shares[sh.ID] = sh
		return s.save(shares)
	})
}

// Peek returns a copy of a share without consuming a download. It validates the
// token and liveness so callers can serve a clean 404/410.
func (s *Store) Peek(id, token string) (Share, error) {
	var out Share
	err := s.withLock(false, func() error {
		shares, err := s.load()
		if err != nil {
			return err
		}
		sh, err := liveShare(shares, id, token)
		if err != nil {
			return err
		}
		out = *sh
		return nil
	})
	return out, err
}

// Claim validates and consumes one download of a share, persisting the
// incremented counter. This is the one-time action.
func (s *Store) Claim(id, token string) (Share, error) {
	var out Share
	err := s.withLock(true, func() error {
		shares, err := s.load()
		if err != nil {
			return err
		}
		sh, err := liveShare(shares, id, token)
		if err != nil {
			return err
		}
		sh.Downloads++
		if err := s.save(shares); err != nil {
			return err
		}
		out = *sh
		return nil
	})
	return out, err
}

// liveShare looks up a share, checks its token in constant time, and confirms it
// is neither expired nor exhausted.
func liveShare(shares map[string]*Share, id, token string) (*Share, error) {
	sh, ok := shares[id]
	if !ok {
		return nil, errNotFound
	}
	if subtle.ConstantTimeCompare([]byte(sh.Token), []byte(token)) != 1 {
		return nil, errBadToken
	}
	if sh.expired(time.Now()) || sh.exhausted() {
		return nil, errGone
	}
	return sh, nil
}

// Remove revokes a share and deletes its ciphertext blob.
func (s *Store) Remove(id string) error {
	return s.withLock(true, func() error {
		shares, err := s.load()
		if err != nil {
			return err
		}
		if _, ok := shares[id]; !ok {
			return errNotFound
		}
		delete(shares, id)
		if err := s.save(shares); err != nil {
			return err
		}
		if err := os.Remove(s.blobPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
}

// List returns all shares, newest first.
func (s *Store) List() ([]Share, error) {
	var out []Share
	err := s.withLock(false, func() error {
		shares, err := s.load()
		if err != nil {
			return err
		}
		out = make([]Share, 0, len(shares))
		for _, sh := range shares {
			out = append(out, *sh)
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, err
}

// randToken returns n random bytes as an unpadded URL-safe base64 string,
// suitable for unguessable IDs, tokens, and key material.
func randToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// shareLink assembles the recipient link. The decryption key is placed in the
// fragment (after '#'), which browsers never send to the server.
func shareLink(baseURL, id, token, keyB64 string) string {
	return fmt.Sprintf("%s/d/%s?t=%s#k=%s", baseURL, id, token, keyB64)
}
