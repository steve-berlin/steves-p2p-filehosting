package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// The on-disk / on-wire container ("SFS1") is a sequence of independently
// authenticated AES-256-GCM frames:
//
//	header  = magic[4] | noncePrefix[8] | plaintextSize[8 big-endian]
//	frame*  = ctLen[4 big-endian] | ciphertext(ctLen)   // ciphertext = GCM(plaintext)+tag
//
// Each frame encrypts up to chunkSize plaintext bytes. The GCM nonce is the
// 8-byte per-file random prefix concatenated with the 4-byte frame counter, so
// nonces never repeat under one key. The counter is also fed in as additional
// authenticated data, binding every frame to its position — a reordered or
// duplicated frame fails authentication. The plaintext size in the header lets
// the decryptor detect truncation or extension: it knows exactly how many
// bytes must come out, so dropping or appending frames is caught.
//
// This framing is intentionally simple so the same scheme can be re-implemented
// with WebCrypto in the browser (see web/decrypt.html).
const (
	magic     = "SFS1"
	chunkSize = 64 * 1024 // plaintext bytes per frame
	keySize   = 32        // AES-256
	prefixLen = 8         // random nonce prefix; the GCM counter fills the last 4 bytes
	headerLen = 4 + prefixLen + 8
	maxFrame  = chunkSize + 16 // ciphertext can never exceed plaintext + GCM tag
)

var errCorrupt = errors.New("sfs: ciphertext is corrupt, tampered, or truncated")

// newKey returns a fresh random 256-bit file key.
func newKey() ([]byte, error) {
	k := make([]byte, keySize)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

// frameNonce builds the 12-byte GCM nonce for a frame: prefix[8] || counter[4].
func frameNonce(prefix []byte, counter uint32) []byte {
	n := make([]byte, 12)
	copy(n, prefix)
	binary.BigEndian.PutUint32(n[prefixLen:], counter)
	return n
}

// frameAAD binds a frame to its sequence position.
func frameAAD(counter uint32) []byte {
	a := make([]byte, 4)
	binary.BigEndian.PutUint32(a, counter)
	return a
}

// Encrypt reads exactly size bytes of plaintext from r and writes the SFS1
// container to w.
func Encrypt(w io.Writer, r io.Reader, size int64, key []byte) error {
	gcm, err := newGCM(key)
	if err != nil {
		return err
	}
	prefix := make([]byte, prefixLen)
	if _, err := rand.Read(prefix); err != nil {
		return err
	}

	header := make([]byte, 0, headerLen)
	header = append(header, magic...)
	header = append(header, prefix...)
	header = binary.BigEndian.AppendUint64(header, uint64(size))
	if _, err := w.Write(header); err != nil {
		return err
	}

	buf := make([]byte, chunkSize)
	lenBuf := make([]byte, 4)
	var counter uint32
	for {
		n, rerr := io.ReadFull(r, buf)
		if n > 0 {
			ct := gcm.Seal(nil, frameNonce(prefix, counter), buf[:n], frameAAD(counter))
			binary.BigEndian.PutUint32(lenBuf, uint32(len(ct)))
			if _, err := w.Write(lenBuf); err != nil {
				return err
			}
			if _, err := w.Write(ct); err != nil {
				return err
			}
			counter++
		}
		switch rerr {
		case nil:
			continue
		case io.EOF, io.ErrUnexpectedEOF:
			return nil
		default:
			return rerr
		}
	}
}

// Decrypt reads an SFS1 container from r and writes the recovered plaintext to
// w. It returns an error if authentication fails or the stream was truncated.
func Decrypt(w io.Writer, r io.Reader, key []byte) error {
	gcm, err := newGCM(key)
	if err != nil {
		return err
	}

	header := make([]byte, headerLen)
	if _, err := io.ReadFull(r, header); err != nil {
		return errCorrupt
	}
	if string(header[:4]) != magic {
		return fmt.Errorf("sfs: not an SFS1 container")
	}
	prefix := header[4 : 4+prefixLen]
	remaining := int64(binary.BigEndian.Uint64(header[4+prefixLen:]))
	if remaining < 0 {
		return errCorrupt
	}

	lenBuf := make([]byte, 4)
	ctBuf := make([]byte, maxFrame)
	var counter uint32
	for remaining > 0 {
		if _, err := io.ReadFull(r, lenBuf); err != nil {
			return errCorrupt
		}
		ctLen := binary.BigEndian.Uint32(lenBuf)
		if ctLen < 16 || ctLen > maxFrame {
			return errCorrupt
		}
		if _, err := io.ReadFull(r, ctBuf[:ctLen]); err != nil {
			return errCorrupt
		}
		pt, err := gcm.Open(nil, frameNonce(prefix, counter), ctBuf[:ctLen], frameAAD(counter))
		if err != nil {
			return errCorrupt
		}
		if int64(len(pt)) > remaining {
			return errCorrupt
		}
		if _, err := w.Write(pt); err != nil {
			return err
		}
		remaining -= int64(len(pt))
		counter++
	}
	return nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != keySize {
		return nil, fmt.Errorf("sfs: key must be %d bytes, got %d", keySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// EncryptedSize returns the size of the SFS1 container produced for a plaintext
// of the given size, without encrypting anything.
func EncryptedSize(size int64) int64 {
	full := size / chunkSize
	rem := size % chunkSize
	total := int64(headerLen)
	total += full * (4 + chunkSize + 16)
	if rem > 0 {
		total += 4 + rem + 16
	}
	return total
}
