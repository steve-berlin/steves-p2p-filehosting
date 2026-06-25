package main

import (
	"context"
	"io"
	"net"
	"testing"
)

func TestHasMethod(t *testing.T) {
	cases := []struct {
		methods, want string
		expect        bool
	}{
		{"COOKIE,SAFECOOKIE", "COOKIE", true},
		{"SAFECOOKIE", "COOKIE", false}, // must not substring-match
		{"NULL", "NULL", true},
		{"COOKIE,SAFECOOKIE", "SAFECOOKIE", true},
		{"NULL", "COOKIE", false},
	}
	for _, c := range cases {
		if got := hasMethod(c.methods, c.want); got != c.expect {
			t.Errorf("hasMethod(%q,%q)=%v, want %v", c.methods, c.want, got, c.expect)
		}
	}
}

func TestParseProtocolInfo(t *testing.T) {
	lines := []string{
		"PROTOCOLINFO 1",
		`AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE="/run/tor/control.authcookie"`,
		"VERSION Tor=\"0.4.8.0\"",
		"OK",
	}
	methods, cookie := parseProtocolInfo(lines)
	if methods != "COOKIE,SAFECOOKIE" {
		t.Errorf("methods = %q", methods)
	}
	if cookie != "/run/tor/control.authcookie" {
		t.Errorf("cookie = %q", cookie)
	}
}

// TestSocks5Dialer drives socks5Connect against an in-process SOCKS5 server,
// confirming the no-auth CONNECT handshake completes and the destination host is
// sent as a domain name (so Tor would resolve a .onion).
func TestSocks5Dialer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvErr := make(chan error, 1)
	gotHost := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		defer c.Close()
		greeting := make([]byte, 3)
		if _, err := io.ReadFull(c, greeting); err != nil {
			srvErr <- err
			return
		}
		c.Write([]byte{0x05, 0x00}) // no-auth
		head := make([]byte, 4)
		io.ReadFull(c, head) // VER CMD RSV ATYP
		if head[3] != 0x03 {
			srvErr <- errAType(head[3])
			return
		}
		l := make([]byte, 1)
		io.ReadFull(c, l)
		host := make([]byte, int(l[0]))
		io.ReadFull(c, host)
		io.ReadFull(c, make([]byte, 2)) // port
		gotHost <- string(host)
		c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) // success
		c.Write([]byte("OK"))
		srvErr <- nil
	}()

	dial := socks5Dialer(ln.Addr().String())
	conn, err := dial(context.Background(), "tcp", "example.onion:80")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	got := make([]byte, 2)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "OK" {
		t.Fatalf("tunneled read = %q", got)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server: %v", err)
	}
	if h := <-gotHost; h != "example.onion" {
		t.Fatalf("proxy received host %q, want example.onion", h)
	}
}

type errAType byte

func (e errAType) Error() string { return "unexpected SOCKS5 address type" }
