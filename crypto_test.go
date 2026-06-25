package main

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func roundTrip(t *testing.T, size int) {
	t.Helper()
	plain := make([]byte, size)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	key, err := newKey()
	if err != nil {
		t.Fatal(err)
	}

	var ct bytes.Buffer
	if err := Encrypt(&ct, bytes.NewReader(plain), int64(size), key); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if got := int64(ct.Len()); got != EncryptedSize(int64(size)) {
		t.Errorf("EncryptedSize mismatch: got %d, container %d", EncryptedSize(int64(size)), got)
	}

	var out bytes.Buffer
	if err := Decrypt(&out, bytes.NewReader(ct.Bytes()), key); err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(out.Bytes(), plain) {
		t.Errorf("round trip mismatch for size %d", size)
	}
}

func TestRoundTripSizes(t *testing.T) {
	for _, size := range []int{0, 1, 100, chunkSize - 1, chunkSize, chunkSize + 1, 3 * chunkSize, 3*chunkSize + 7} {
		roundTrip(t, size)
	}
}

func TestWrongKeyFails(t *testing.T) {
	key, _ := newKey()
	other, _ := newKey()
	var ct bytes.Buffer
	Encrypt(&ct, bytes.NewReader([]byte("secret payload")), 14, key)
	if err := Decrypt(&bytes.Buffer{}, bytes.NewReader(ct.Bytes()), other); err == nil {
		t.Fatal("decrypt with wrong key should fail")
	}
}

func TestTamperDetected(t *testing.T) {
	key, _ := newKey()
	plain := bytes.Repeat([]byte("A"), chunkSize+50)
	var ct bytes.Buffer
	Encrypt(&ct, bytes.NewReader(plain), int64(len(plain)), key)

	b := ct.Bytes()
	b[headerLen+8] ^= 0xff // flip a ciphertext byte in the first frame
	if err := Decrypt(&bytes.Buffer{}, bytes.NewReader(b), key); err != errCorrupt {
		t.Fatalf("expected errCorrupt, got %v", err)
	}
}

func TestTruncationDetected(t *testing.T) {
	key, _ := newKey()
	plain := bytes.Repeat([]byte("B"), 2*chunkSize)
	var ct bytes.Buffer
	Encrypt(&ct, bytes.NewReader(plain), int64(len(plain)), key)

	// Drop the final frame; the header still claims the full size.
	truncated := ct.Bytes()[:headerLen+4+chunkSize+16]
	if err := Decrypt(&bytes.Buffer{}, bytes.NewReader(truncated), key); err != errCorrupt {
		t.Fatalf("expected errCorrupt on truncation, got %v", err)
	}
}
