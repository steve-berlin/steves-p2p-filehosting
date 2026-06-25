package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

//go:embed web/decrypt.html
var webFS embed.FS

// Server wires the HTTP handlers to a Store. secret authenticates the
// challenges used to gate allowlisted shares (kept only in memory).
type Server struct {
	store  *Store
	secret []byte
}

func newServer(store *Store) (*Server, error) {
	secret, err := newServerSecret()
	if err != nil {
		return nil, err
	}
	return &Server{store: store, secret: secret}, nil
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/d/", s.handlePage)
	mux.HandleFunc("/challenge/", s.handleChallenge)
	mux.HandleFunc("/raw/", s.handleRaw)
	mux.HandleFunc("/", s.handleRoot)
	return mux
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	// Reveal nothing about the service to a bare probe.
	http.Error(w, "not found", http.StatusNotFound)
}

// handlePage serves the in-browser decryption page. It does not consume a
// download — it only validates liveness so a dead link 404/410s before the
// recipient bothers fetching ciphertext.
func (s *Server) handlePage(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/d/")
	token := r.URL.Query().Get("t")
	if _, err := s.store.Peek(id, token); err != nil {
		writeShareError(w, err)
		return
	}
	page, err := webFS.ReadFile("web/decrypt.html")
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// The decrypt page runs only its own inline script and talks only to this
	// origin; a strict CSP keeps an injected script from exfiltrating the key.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'; style-src 'unsafe-inline'")
	w.Write(page)
}

// handleChallenge issues a signing challenge for an allowlisted share. It does
// not consume a download.
func (s *Server) handleChallenge(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/challenge/")
	token := r.URL.Query().Get("t")
	sh, err := s.store.Peek(id, token)
	if err != nil {
		writeShareError(w, err)
		return
	}
	challenge, err := makeChallenge(s.secret, sh.ID, time.Now())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprint(w, challenge)
}

// authorized reports whether a request carries a valid challenge response from
// an allowlisted recipient of sh.
func (s *Server) authorized(r *http.Request, sh Share) bool {
	q := r.URL.Query()
	challenge, pk, sigStr := q.Get("c"), q.Get("pk"), q.Get("sig")
	if challenge == "" || pk == "" || sigStr == "" {
		return false
	}
	nonce, err := verifyChallenge(s.secret, sh.ID, challenge, time.Now())
	if err != nil {
		return false
	}
	sig, err := b64dec(sigStr)
	if err != nil {
		return false
	}
	return authorizeRecipient(sh.Recipients, pk, nonce, sig)
}

// handleRaw consumes one download and streams the ciphertext blob. This is the
// one-time action. For allowlisted shares it first requires a valid
// challenge-response proving the recipient holds a registered private key.
func (s *Server) handleRaw(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/raw/")
	token := r.URL.Query().Get("t")
	sh, err := s.store.Peek(id, token)
	if err != nil {
		writeShareError(w, err)
		return
	}
	if sh.restricted() && !s.authorized(r, sh) {
		w.Header().Set("WWW-Authenticate", "SFS-Ed25519")
		http.Error(w, "this share is restricted to specific recipients; download it with: sfs get <link> --identity <keyfile>", http.StatusUnauthorized)
		return
	}

	sh, err = s.store.Claim(id, token)
	if err != nil {
		writeShareError(w, err)
		return
	}
	f, err := os.Open(s.store.blobPath(id))
	if err != nil {
		http.Error(w, "blob missing", http.StatusInternalServerError)
		return
	}
	defer f.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Filename", sanitizeHeader(sh.Filename))
	w.Header().Set("X-Content-Type", sanitizeHeader(sh.ContentType))
	w.Header().Set("Access-Control-Expose-Headers", "X-Filename, X-Content-Type")
	http.ServeContent(w, r, "", sh.CreatedAt, f)
	log.Printf("served %s (%q) — download %d/%d", id, sh.Filename, sh.Downloads, sh.MaxDownloads)
}

func writeShareError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errGone):
		http.Error(w, "link expired or already used", http.StatusGone)
	default:
		// Treat unknown id and bad token identically so the endpoint can't be
		// used to confirm which share IDs exist.
		http.Error(w, "not found", http.StatusNotFound)
	}
}

// sanitizeHeader strips characters that aren't safe in an HTTP header value.
func sanitizeHeader(v string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, v)
}

// listenAndServe runs the server. With useTLS it ensures a self-signed cert in
// the data dir and serves HTTPS; otherwise plain HTTP (trusted LANs only).
func (s *Server) listenAndServe(addr, publicHost string, useTLS bool) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if !useTLS {
		log.Printf("listening on http://%s (plaintext — trusted networks only)", addr)
		return srv.ListenAndServe()
	}

	certPath := filepath.Join(s.store.dir, "cert.pem")
	keyPath := filepath.Join(s.store.dir, "key.pem")
	fp, err := ensureCert(certPath, keyPath, publicHost)
	if err != nil {
		return err
	}
	log.Printf("listening on https://%s", addr)
	log.Printf("TLS certificate SHA-256 fingerprint: %s", fp)
	log.Printf("(self-signed — share this fingerprint so recipients can verify it)")
	return srv.ListenAndServeTLS(certPath, keyPath)
}

// ensureCert generates a self-signed ECDSA P-256 certificate at certPath/keyPath
// if absent, and returns the certificate's SHA-256 fingerprint.
func ensureCert(certPath, keyPath, publicHost string) (string, error) {
	if _, err := os.Stat(certPath); err == nil {
		return certFingerprint(certPath)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", err
	}
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "sfs"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	if host := hostOnly(publicHost); host != "" && host != "localhost" {
		if ip := net.ParseIP(host); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, host)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", err
	}
	if err := writePEM(certPath, "CERTIFICATE", der, 0o644); err != nil {
		return "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", err
	}
	if err := writePEM(keyPath, "PRIVATE KEY", keyDER, 0o600); err != nil {
		return "", err
	}
	return fingerprint(der), nil
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	defer f.Close()
	return pem.Encode(f, &pem.Block{Type: typ, Bytes: der})
}

func certFingerprint(certPath string) (string, error) {
	b, err := os.ReadFile(certPath)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return "", fmt.Errorf("sfs: %s is not valid PEM", certPath)
	}
	return fingerprint(block.Bytes), nil
}

// fingerprint returns the colon-separated hex SHA-256 of a DER certificate.
func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = hex.EncodeToString([]byte{b})
	}
	return strings.ToUpper(strings.Join(parts, ":"))
}

// hostOnly returns the host portion of a "host" or "host:port" string.
func hostOnly(hostport string) string {
	if hostport == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// tlsClientConfig is used by `sfs get`. With insecure it accepts the
// self-signed server cert (no chain verification).
func tlsClientConfig(insecure bool) *tls.Config {
	return &tls.Config{InsecureSkipVerify: insecure} // #nosec G402 — opt-in via --insecure for self-signed hosts
}
