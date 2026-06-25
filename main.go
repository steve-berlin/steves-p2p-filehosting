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
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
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
  sfs serve [--addr :8443] [--public host:port] [--data DIR] [--http]
  sfs add <file> [--expiry 24h] [--max 1] [--host https://host:port] [--data DIR]
  sfs ls   [--data DIR]
  sfs rm   <id> [--data DIR]
  sfs get  <link> [-o out] [--insecure]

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
	pos := parseArgs(fs, args)
	if len(pos) != 1 {
		return errors.New("add requires exactly one <file> argument")
	}
	path := pos[0]

	store, err := openStore(*data)
	if err != nil {
		return err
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
	fmt.Fprintln(os.Stderr, "send this link over a private channel — anyone holding it can fetch the file.")
	return nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	data := dataFlag(fs)
	addr := fs.String("addr", defaultAddr, "listen address")
	public := fs.String("public", "", "public host:port used when building links (e.g. 203.0.113.5:8443)")
	useHTTP := fs.Bool("http", false, "serve plaintext HTTP instead of HTTPS (trusted LANs only)")
	parseArgs(fs, args)

	store, err := openStore(*data)
	if err != nil {
		return err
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

	return newServer(store).listenAndServe(*addr, *public, !*useHTTP)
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
	pos := parseArgs(fs, args)
	if len(pos) != 1 {
		return errors.New("get requires exactly one <link> argument")
	}

	id, token, key, origin, err := parseLink(pos[0])
	if err != nil {
		return err
	}
	rawURL := fmt.Sprintf("%s/raw/%s?t=%s", origin, url.PathEscape(id), url.QueryEscape(token))

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsClientConfig(*insecure)}}
	resp, err := client.Get(rawURL)
	if err != nil {
		if !*insecure && strings.Contains(err.Error(), "certificate") {
			return fmt.Errorf("%w\nthis host likely uses a self-signed certificate; re-run with --insecure", err)
		}
		return err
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
