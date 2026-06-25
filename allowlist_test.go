package main

import (
	"testing"
	"time"
)

func TestChallengeRoundTrip(t *testing.T) {
	secret, err := newServerSecret()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := generateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	ch, err := makeChallenge(secret, "share123", now)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := verifyChallenge(secret, "share123", ch, now)
	if err != nil {
		t.Fatalf("verifyChallenge: %v", err)
	}

	pub, sig, err := signChallenge(priv, ch)
	if err != nil {
		t.Fatal(err)
	}
	sigBytes, _ := b64dec(sig)
	if !authorizeRecipient([]string{pubB64(priv)}, pub, nonce, sigBytes) {
		t.Fatal("valid signature from allowlisted key should authorize")
	}
}

func TestChallengeRejections(t *testing.T) {
	secret, _ := newServerSecret()
	other, _ := newServerSecret()
	now := time.Now()
	ch, _ := makeChallenge(secret, "id1", now)

	if _, err := verifyChallenge(secret, "id2", ch, now); err == nil {
		t.Error("challenge bound to id1 must not verify for id2")
	}
	if _, err := verifyChallenge(other, "id1", ch, now); err == nil {
		t.Error("challenge must not verify under a different secret")
	}
	if _, err := verifyChallenge(secret, "id1", ch, now.Add(3*time.Minute)); err == nil {
		t.Error("expired challenge must not verify")
	}
}

func TestAuthorizeRejectsOutsider(t *testing.T) {
	secret, _ := newServerSecret()
	allowed, _ := generateIdentity()
	outsider, _ := generateIdentity()
	now := time.Now()
	ch, _ := makeChallenge(secret, "id", now)
	nonce, _ := verifyChallenge(secret, "id", ch, now)

	_, sig, _ := signChallenge(outsider, ch)
	sigBytes, _ := b64dec(sig)
	// Outsider signs correctly but is not on the allowlist.
	if authorizeRecipient([]string{pubB64(allowed)}, pubB64(outsider), nonce, sigBytes) {
		t.Fatal("a key not on the allowlist must be rejected")
	}
}
