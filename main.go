// Command sfs is a minimal, secure, no-domain file host.
//
// Files are encrypted with a per-file key (AES-256-GCM); that key lives only in
// the link's fragment, so the server stores ciphertext it cannot decrypt. Links
// are unguessable bearer tokens with an expiry and a download limit (one-time by
// default). See README.md for the threat model and operational caveats.
package main

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

const defaultAddr = ":8443"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "add":
		err = cmdAdd(os.Args[2:])
	case "serve":
		err = cmdServe(os.Args[2:])
	case "ls":
		err = cmdLs(os.Args[2:])
	case "rm":
		err = cmdRm(os.Args[2:])
	case "get":
		err = cmdGet(os.Args[2:])
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "allow":
		err = cmdAllow(os.Args[2:])
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `sfs — secure no-domain file host

Usage:
  sfs serve  [--addr :8443] [--public host:port] [--data DIR] [--http]
             [--tor] [--tor-control host:port] [--tor-password PW]
  sfs add    <file> [--expiry 24h] [--max 1] [--to names/keys] [--host URL] [--data DIR]
  sfs ls     [--data DIR]
  sfs rm     <id> [--data DIR]
  sfs get    <link> [-o out] [--insecure] [--identity keyfile] [--tor] [--socks host:port]
  sfs keygen [-o identityfile]
  sfs allow  add <name> <pubkey> | ls | rm <name>   [--data DIR]

Run 'sfs <command> -h' for command-specific flags.
`)
}

// dataFlag registers the shared --data flag.
func dataFlag(fs *flag.FlagSet) *string {
	return fs.String("data", "sfs-data", "data directory for blobs, manifest, config and TLS material")
}

// parseArgs parses fs while permuting positional arguments, so flags may appear
// before or after positionals (the stdlib flag package stops at the first
// positional). It returns the collected positional arguments.
func parseArgs(fs *flag.FlagSet, args []string) []string {
	var positional []string
	for {
		fs.Parse(args)
		if fs.NArg() == 0 {
			return positional
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func cmdAdd(args []string) error {
	fs := flag.NewFlagSet("add", flag.ExitOnError)
	data := dataFlag(fs)
	expiry := fs.Duration("expiry", 24*time.Hour, "how long the link stays valid (0 = never)")
	max := fs.Int("max", 1, "maximum number of downloads (0 = unlimited)")
	host := fs.String("host", "", "public base URL for the link (overrides stored config)")
	to := fs.String("to", "", "restrict to comma-separated allowlist names or public keys (default: open link)")
	pos := parseArgs(fs, args)
	if len(pos) != 1 {
		return errors.New("add requires exactly one <file> argument")
	}
	path := pos[0]

	store, err := openStore(*data)
	if err != nil {
		return err
	}

	var recipients []string
	if *to != "" {
		recipients, err = store.ResolveRecipients(strings.Split(*to, ","))
		if err != nil {
			return err
		}
	}
	base := *host
	if base == "" {
		base = store.BaseURL()
	}
	if base == "" {
		base = "https://localhost" + defaultAddr
		fmt.Fprintf(os.Stderr, "warning: no public host set; using %s. Pass --host or run 'serve --public'.\n", base)
	}
	base = strings.TrimRight(base, "/")

	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("%s is a directory", path)
	}

	key, err := newKey()
	if err != nil {
		return err
	}
	id, err := randToken(12)
	if err != nil {
		return err
	}
	token, err := randToken(24)
	if err != nil {
		return err
	}

	blob, err := os.OpenFile(store.blobPath(id), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := Encrypt(blob, in, info.Size(), key); err != nil {
		blob.Close()
		os.Remove(store.blobPath(id))
		return err
	}
	if err := blob.Close(); err != nil {
		os.Remove(store.blobPath(id))
		return err
	}

	sh := &Share{
		ID:           id,
		Token:        token,
		Filename:     filepath.Base(path),
		ContentType:  detectContentType(path),
		Size:         EncryptedSize(info.Size()),
		MaxDownloads: *max,
		CreatedAt:    time.Now(),
		Recipients:   recipients,
	}
	if *expiry > 0 {
		sh.ExpiresAt = time.Now().Add(*expiry)
	}
	if err := store.Add(sh); err != nil {
		os.Remove(store.blobPath(id))
		return err
	}

	link := shareLink(base, id, token, base64.RawURLEncoding.EncodeToString(key))
	fmt.Println(link)
	fmt.Fprintf(os.Stderr, "\nshared %q (id %s)\n", sh.Filename, id)
	if !sh.ExpiresAt.IsZero() {
		fmt.Fprintf(os.Stderr, "expires %s\n", sh.ExpiresAt.Format(time.RFC1123))
	}
	fmt.Fprintf(os.Stderr, "downloads allowed: %s\n", maxLabel(*max))
	if len(recipients) > 0 {
		fmt.Fprintf(os.Stderr, "restricted to %d recipient key(s): download requires 'sfs get <link> --identity <keyfile>'.\n", len(recipients))
	} else {
		fmt.Fprintln(os.Stderr, "send this link over a private channel — anyone holding it can fetch the file.")
	}
	return nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	data := dataFlag(fs)
	addr := fs.String("addr", defaultAddr, "listen address")
	public := fs.String("public", "", "public host:port used when building links (e.g. 203.0.113.5:8443)")
	useHTTP := fs.Bool("http", false, "serve plaintext HTTP instead of HTTPS (trusted LANs only)")
	useTor := fs.Bool("tor", false, "publish a Tor .onion via the Tor control port (implies plaintext local HTTP)")
	torControl := fs.String("tor-control", "", "Tor control address (default 127.0.0.1:9051)")
	torPassword := fs.String("tor-password", "", "Tor control password (default: cookie/NULL auth)")
	parseArgs(fs, args)

	store, err := openStore(*data)
	if err != nil {
		return err
	}
	srv, err := newServer(store)
	if err != nil {
		return err
	}

	// Tor: publish an ephemeral onion that maps to the local listener. Tor
	// provides the transport encryption and authenticated address, so we serve
	// plaintext HTTP locally behind it.
	if *useTor {
		port, err := localPort(*addr)
		if err != nil {
			return err
		}
		onion, err := publishOnion(*torControl, *torPassword, port)
		if err != nil {
			return err
		}
		defer onion.Close()
		if err := store.SetBaseURL("http://" + onion.Address); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Tor hidden service: http://%s\n", onion.Address)
		fmt.Fprintln(os.Stderr, "links will use this .onion; recipients fetch with 'sfs get <link> --tor'.")
		return srv.listenAndServe(*addr, "", false)
	}

	if *public != "" {
		scheme := "https"
		if *useHTTP {
			scheme = "http"
		}
		if err := store.SetBaseURL(scheme + "://" + *public); err != nil {
			return err
		}
	}
	if store.BaseURL() == "" {
		fmt.Fprintln(os.Stderr, "note: no --public host set; 'add' will default to localhost. Set --public so links point at this machine.")
	}

	return srv.listenAndServe(*addr, *public, !*useHTTP)
}

// localPort extracts the numeric port from a listen address like ":8443".
func localPort(addr string) (int, error) {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, fmt.Errorf("invalid --addr %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return 0, fmt.Errorf("invalid port in --addr %q", addr)
	}
	return port, nil
}

func cmdLs(args []string) error {
	fs := flag.NewFlagSet("ls", flag.ExitOnError)
	data := dataFlag(fs)
	parseArgs(fs, args)
	store, err := openStore(*data)
	if err != nil {
		return err
	}
	shares, err := store.List()
	if err != nil {
		return err
	}
	if len(shares) == 0 {
		fmt.Println("no shares")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tFILE\tDOWNLOADS\tEXPIRES\tSTATUS")
	now := time.Now()
	for _, sh := range shares {
		status := "active"
		if sh.expired(now) {
			status = "expired"
		} else if sh.exhausted() {
			status = "used up"
		}
		fmt.Fprintf(tw, "%s\t%s\t%d/%s\t%s\t%s\n",
			sh.ID, sh.Filename, sh.Downloads, maxLabel(sh.MaxDownloads), expiryLabel(sh.ExpiresAt), status)
	}
	return tw.Flush()
}

func cmdRm(args []string) error {
	fs := flag.NewFlagSet("rm", flag.ExitOnError)
	data := dataFlag(fs)
	pos := parseArgs(fs, args)
	if len(pos) != 1 {
		return errors.New("rm requires exactly one <id> argument")
	}
	store, err := openStore(*data)
	if err != nil {
		return err
	}
	if err := store.Remove(pos[0]); err != nil {
		return err
	}
	fmt.Printf("revoked %s\n", pos[0])
	return nil
}

func cmdGet(args []string) error {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	out := fs.String("o", "", "output path (default: the original filename)")
	insecure := fs.Bool("insecure", false, "accept a self-signed TLS certificate")
	identityPath := fs.String("identity", "", "Ed25519 identity file, required for allowlisted shares")
	useTor := fs.Bool("tor", false, "route the download through Tor's SOCKS5 proxy")
	socks := fs.String("socks", "", "SOCKS5 proxy address (implies Tor routing; default 127.0.0.1:9050)")
	pos := parseArgs(fs, args)
	if len(pos) != 1 {
		return errors.New("get requires exactly one <link> argument")
	}

	id, token, key, origin, err := parseLink(pos[0])
	if err != nil {
		return err
	}
	rawURL := fmt.Sprintf("%s/raw/%s?t=%s", origin, url.PathEscape(id), url.QueryEscape(token))

	transport := &http.Transport{TLSClientConfig: tlsClientConfig(*insecure)}
	// .onion addresses are only reachable through Tor, so route automatically.
	if *useTor || *socks != "" || strings.Contains(origin, ".onion") {
		transport.DialContext = socks5Dialer(*socks)
	}
	client := &http.Client{Transport: transport}

	resp, err := client.Get(rawURL)
	if err != nil {
		if !*insecure && strings.Contains(err.Error(), "certificate") {
			return fmt.Errorf("%w\nthis host likely uses a self-signed certificate; re-run with --insecure", err)
		}
		return err
	}
	// Allowlisted shares answer the first request with 401; prove identity via
	// a signed challenge and retry.
	if resp.StatusCode == http.StatusUnauthorized {
		resp.Body.Close()
		if *identityPath == "" {
			return errors.New("this share is restricted; pass --identity <keyfile> (run 'sfs keygen' to make one)")
		}
		resp, err = authenticatedGet(client, origin, id, token, rawURL, *identityPath)
		if err != nil {
			return err
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusGone {
		return errors.New("link expired or already used")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned %s", resp.Status)
	}

	dest := *out
	if dest == "" {
		dest = sanitizeFilename(resp.Header.Get("X-Filename"))
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := Decrypt(f, resp.Body, key); err != nil {
		f.Close()
		os.Remove(dest)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Printf("saved %s\n", dest)
	return nil
}

// authenticatedGet performs the challenge-response handshake for an allowlisted
// share and returns the authorized /raw response.
func authenticatedGet(client *http.Client, origin, id, token, rawURL, identityPath string) (*http.Response, error) {
	priv, err := loadIdentity(identityPath)
	if err != nil {
		return nil, err
	}
	chURL := fmt.Sprintf("%s/challenge/%s?t=%s", origin, url.PathEscape(id), url.QueryEscape(token))
	chResp, err := client.Get(chURL)
	if err != nil {
		return nil, err
	}
	defer chResp.Body.Close()
	if chResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("could not get challenge: server returned %s", chResp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(chResp.Body, 4096))
	if err != nil {
		return nil, err
	}
	pub, sig, err := signChallenge(priv, strings.TrimSpace(string(body)))
	if err != nil {
		return nil, err
	}
	authURL := fmt.Sprintf("%s&c=%s&pk=%s&sig=%s", rawURL,
		url.QueryEscape(strings.TrimSpace(string(body))), url.QueryEscape(pub), url.QueryEscape(sig))
	resp, err := client.Get(authURL)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		resp.Body.Close()
		return nil, errors.New("server rejected this identity (not on the share's allowlist)")
	}
	return resp, nil
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("o", "sfs-identity", "path to write the private identity file")
	parseArgs(fs, args)
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("%s already exists; refusing to overwrite", *out)
	}
	priv, err := generateIdentity()
	if err != nil {
		return err
	}
	if err := saveIdentity(*out, priv); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "private identity written to %s — keep it secret.\n", *out)
	fmt.Fprintln(os.Stderr, "send this public key to the operator so they can allowlist you:")
	fmt.Println(pubB64(priv))
	return nil
}

func cmdAllow(args []string) error {
	fs := flag.NewFlagSet("allow", flag.ExitOnError)
	data := dataFlag(fs)
	pos := parseArgs(fs, args)
	if len(pos) == 0 {
		return errors.New("allow requires a subcommand: add <name> <pubkey> | ls | rm <name>")
	}
	store, err := openStore(*data)
	if err != nil {
		return err
	}
	switch pos[0] {
	case "add":
		if len(pos) != 3 {
			return errors.New("usage: sfs allow add <name> <pubkey>")
		}
		if err := store.AllowAdd(pos[1], pos[2]); err != nil {
			return err
		}
		fmt.Printf("allowlisted %s\n", pos[1])
		return nil
	case "rm":
		if len(pos) != 2 {
			return errors.New("usage: sfs allow rm <name>")
		}
		if err := store.AllowRemove(pos[1]); err != nil {
			return err
		}
		fmt.Printf("removed %s\n", pos[1])
		return nil
	case "ls":
		m, err := store.AllowList()
		if err != nil {
			return err
		}
		if len(m) == 0 {
			fmt.Println("no recipients in allowlist")
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tPUBLIC KEY")
		for name, pub := range m {
			fmt.Fprintf(tw, "%s\t%s\n", name, pub)
		}
		return tw.Flush()
	default:
		return fmt.Errorf("unknown allow subcommand %q", pos[0])
	}
}

// parseLink extracts the id, token, key, and origin from a share link of the
// form https://host:port/d/<id>?t=<token>#k=<keyB64url>.
func parseLink(link string) (id, token string, key []byte, origin string, err error) {
	u, err := url.Parse(link)
	if err != nil {
		return "", "", nil, "", err
	}
	id = strings.TrimPrefix(u.Path, "/d/")
	if id == "" || id == u.Path {
		return "", "", nil, "", errors.New("link missing /d/<id> path")
	}
	token = u.Query().Get("t")
	if token == "" {
		return "", "", nil, "", errors.New("link missing token (?t=)")
	}
	frag := u.Fragment
	m := strings.TrimPrefix(frag, "k=")
	if m == frag {
		// Fragment may be "k=..." or contain it after '&'.
		for _, part := range strings.Split(frag, "&") {
			if v := strings.TrimPrefix(part, "k="); v != part {
				m = v
				break
			}
		}
	}
	if m == "" {
		return "", "", nil, "", errors.New("link missing key fragment (#k=)")
	}
	key, err = base64.RawURLEncoding.DecodeString(m)
	if err != nil || len(key) != keySize {
		return "", "", nil, "", errors.New("link contains a malformed key")
	}
	origin = u.Scheme + "://" + u.Host
	return id, token, key, origin, nil
}

func detectContentType(path string) string {
	if t := mime.TypeByExtension(filepath.Ext(path)); t != "" {
		return t
	}
	return "application/octet-stream"
}

// sanitizeFilename reduces a server-supplied filename to a safe basename.
func sanitizeFilename(name string) string {
	name = filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	if name == "" || name == "." || name == ".." || name == "/" {
		return "download"
	}
	return name
}

func maxLabel(n int) string {
	if n <= 0 {
		return "∞"
	}
	return fmt.Sprintf("%d", n)
}

func expiryLabel(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.Format("2006-01-02 15:04")
}
