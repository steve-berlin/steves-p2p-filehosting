package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// Tor support is entirely stdlib: serving publishes an ephemeral v3 onion via
// the Tor control protocol (ADD_ONION), and downloading routes through Tor's
// SOCKS5 proxy with a minimal CONNECT dialer. Both are opt-in via --tor, so the
// operator and recipient choose Tor per invocation.

// ---- Control-port onion (serving) ------------------------------------------

// Onion is a published ephemeral hidden service. Its control connection must
// stay open for the service to remain reachable.
type Onion struct {
	Address string // e.g. abcd...xyz.onion
	ctl     net.Conn
}

// Close removes the onion service by dropping the control connection.
func (o *Onion) Close() error {
	if o.ctl != nil {
		return o.ctl.Close()
	}
	return nil
}

// publishOnion connects to a running Tor's control port, authenticates, and maps
// onion port 80 to the local listener. onionPort is fixed at 80 so links need no
// explicit port. password may be empty to use cookie/NULL auth.
func publishOnion(controlAddr, password string, localPort int) (*Onion, error) {
	if controlAddr == "" {
		controlAddr = "127.0.0.1:9051"
	}
	conn, err := net.DialTimeout("tcp", controlAddr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("connect to Tor control port %s: %w (is tor running with ControlPort enabled?)", controlAddr, err)
	}
	c := &control{conn: conn, r: bufio.NewReader(conn)}
	if err := c.authenticate(password); err != nil {
		conn.Close()
		return nil, err
	}
	lines, err := c.cmd(fmt.Sprintf("ADD_ONION NEW:ED25519-V3 Flags=DiscardPK Port=80,127.0.0.1:%d", localPort))
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("ADD_ONION failed: %w", err)
	}
	var serviceID string
	for _, l := range lines {
		if v, ok := strings.CutPrefix(l, "ServiceID="); ok {
			serviceID = v
		}
	}
	if serviceID == "" {
		conn.Close()
		return nil, fmt.Errorf("Tor did not return a service id")
	}
	return &Onion{Address: serviceID + ".onion", ctl: conn}, nil
}

// control is a thin Tor control-protocol client.
type control struct {
	conn net.Conn
	r    *bufio.Reader
}

// cmd sends a command and returns the data/status lines of a 250 reply, or an
// error for any non-2xx final status.
func (c *control) cmd(line string) ([]string, error) {
	if _, err := fmt.Fprintf(c.conn, "%s\r\n", line); err != nil {
		return nil, err
	}
	var data []string
	for {
		raw, err := c.r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		raw = strings.TrimRight(raw, "\r\n")
		if len(raw) < 4 {
			return nil, fmt.Errorf("short control reply: %q", raw)
		}
		code, sep, rest := raw[:3], raw[3], raw[4:]
		if code[0] != '2' {
			return nil, fmt.Errorf("Tor control error: %s", raw)
		}
		data = append(data, rest)
		if sep == ' ' { // final line of the reply
			return data, nil
		}
	}
}

// authenticate negotiates auth via PROTOCOLINFO, preferring NULL, then COOKIE,
// then SAFECOOKIE. An explicit password overrides all of them.
func (c *control) authenticate(password string) error {
	if password != "" {
		_, err := c.cmd(fmt.Sprintf("AUTHENTICATE \"%s\"", password))
		return err
	}
	info, err := c.cmd("PROTOCOLINFO 1")
	if err != nil {
		return err
	}
	methods, cookieFile := parseProtocolInfo(info)

	switch {
	case hasMethod(methods, "NULL"):
		_, err = c.cmd("AUTHENTICATE")
		return err
	case hasMethod(methods, "COOKIE"):
		cookie, err := os.ReadFile(cookieFile)
		if err != nil {
			return fmt.Errorf("read Tor cookie file: %w", err)
		}
		_, err = c.cmd("AUTHENTICATE " + hex.EncodeToString(cookie))
		return err
	case hasMethod(methods, "SAFECOOKIE"):
		return c.safeCookieAuth(cookieFile)
	default:
		return fmt.Errorf("no supported Tor auth method (got %q); pass --tor-password", methods)
	}
}

// hasMethod reports whether the comma-separated method list contains an exact
// method (so "SAFECOOKIE" is not mistaken for "COOKIE").
func hasMethod(methods, want string) bool {
	for _, m := range strings.Split(methods, ",") {
		if m == want {
			return true
		}
	}
	return false
}

// safeCookieAuth performs the SAFECOOKIE challenge handshake.
func (c *control) safeCookieAuth(cookieFile string) error {
	if cookieFile == "" {
		return fmt.Errorf("Tor offers SAFECOOKIE but no cookie file path")
	}
	cookie, err := os.ReadFile(cookieFile)
	if err != nil {
		return fmt.Errorf("read Tor cookie file: %w", err)
	}
	clientNonce := make([]byte, 32)
	if _, err := rand.Read(clientNonce); err != nil {
		return err
	}
	reply, err := c.cmd("AUTHCHALLENGE SAFECOOKIE " + hex.EncodeToString(clientNonce))
	if err != nil {
		return err
	}
	serverNonce := fieldHex(reply, "SERVERNONCE=")
	if serverNonce == nil {
		return fmt.Errorf("Tor SAFECOOKIE: missing SERVERNONCE")
	}
	msg := append(append(append([]byte{}, cookie...), clientNonce...), serverNonce...)
	clientHash := hmacSHA256([]byte("Tor safe cookie authentication controller-to-server hash"), msg)
	_, err = c.cmd("AUTHENTICATE " + hex.EncodeToString(clientHash))
	return err
}

func parseProtocolInfo(lines []string) (methods, cookieFile string) {
	for _, l := range lines {
		if strings.HasPrefix(l, "AUTH ") {
			for _, tok := range strings.Fields(l) {
				if v, ok := strings.CutPrefix(tok, "METHODS="); ok {
					methods = v
				}
				if v, ok := strings.CutPrefix(tok, "COOKIEFILE="); ok {
					cookieFile = strings.Trim(v, "\"")
				}
			}
		}
	}
	return methods, cookieFile
}

func fieldHex(lines []string, key string) []byte {
	for _, l := range lines {
		for _, tok := range strings.Fields(l) {
			if v, ok := strings.CutPrefix(tok, key); ok {
				b, err := hex.DecodeString(v)
				if err == nil {
					return b
				}
			}
		}
	}
	return nil
}

func hmacSHA256(key, msg []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(msg)
	return h.Sum(nil)
}

// ---- SOCKS5 dialer (downloading) -------------------------------------------

// socks5Dialer returns a DialContext that tunnels TCP through a SOCKS5 proxy
// (Tor's, by default 127.0.0.1:9050), passing the destination host by name so
// Tor resolves it — required for .onion addresses.
func socks5Dialer(proxyAddr string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if proxyAddr == "" {
		proxyAddr = "127.0.0.1:9050"
	}
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q", portStr)
		}
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", proxyAddr)
		if err != nil {
			return nil, fmt.Errorf("connect to SOCKS5 proxy %s: %w (is tor running?)", proxyAddr, err)
		}
		if err := socks5Connect(conn, host, port); err != nil {
			conn.Close()
			return nil, err
		}
		return conn, nil
	}
}

// socks5Connect performs a no-auth SOCKS5 CONNECT to host:port (host sent as a
// domain name so the proxy resolves it).
func socks5Connect(conn net.Conn, host string, port int) error {
	if len(host) > 255 {
		return fmt.Errorf("hostname too long for SOCKS5")
	}
	// Greeting: version 5, one method, no authentication (0x00).
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	resp := make([]byte, 2)
	if _, err := readFull(conn, resp); err != nil {
		return err
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		return fmt.Errorf("SOCKS5 proxy rejected no-auth method")
	}
	// CONNECT request with a domain-name address (ATYP 0x03).
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return err
	}
	// Reply: VER REP RSV ATYP BND.ADDR BND.PORT — read header then bound addr.
	head := make([]byte, 4)
	if _, err := readFull(conn, head); err != nil {
		return err
	}
	if head[1] != 0x00 {
		return fmt.Errorf("SOCKS5 CONNECT failed (code %d)", head[1])
	}
	var addrLen int
	switch head[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		l := make([]byte, 1)
		if _, err := readFull(conn, l); err != nil {
			return err
		}
		addrLen = int(l[0])
	default:
		return fmt.Errorf("SOCKS5 unknown address type %d", head[3])
	}
	if _, err := readFull(conn, make([]byte, addrLen+2)); err != nil { // bound addr + port
		return err
	}
	return nil
}

func readFull(conn net.Conn, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		m, err := conn.Read(buf[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
