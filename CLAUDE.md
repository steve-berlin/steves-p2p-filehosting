# CLAUDE.md — sfs project notes

Working notes for agents/developers on this repo. User-facing docs are in
[README.md](README.md). Keep both current as the code changes (project rule).

## What this is

`sfs` is a minimal, secure, no-domain file host in **Go, standard library only
(zero external dependencies)**. It hands a single file to a remote recipient,
end-to-end encrypted, over a direct IP:port. Decisions were made deliberately —
do not reverse them without asking the user:

- **Language:** Go stdlib only. `go.mod` must stay free of a `require` block.
- **Connectivity:** Direct IP:port only (v1). Tor/WebRTC/tunnel are deferred.
- **Security:** Signed one-time links + E2E encryption. The decryption key lives
  **only** in the link fragment and is never stored or sent to the server.
- **Operator interface:** CLI.

## Layout

| File | Responsibility |
|---|---|
| `crypto.go` | SFS1 chunked AES-256-GCM streaming `Encrypt`/`Decrypt`, `newKey`, `EncryptedSize`. |
| `store.go` | `Store`: JSON manifest + `config.json` + `allowlist.json`, flock-guarded, atomic writes. `Share` record (incl. `Recipients`). Link assembly. |
| `allowlist.go` | Ed25519 identities (`keygen`/load), operator allowlist store methods, stateless HMAC challenge issue/verify, signature authorization. |
| `tor.go` | Tor control client (`publishOnion` → ADD_ONION) and a minimal SOCKS5 CONNECT dialer (`socks5Dialer`). Stdlib only. |
| `server.go` | HTTP handlers (`/d/`, `/challenge/`, `/raw/`), self-signed cert auto-gen, in-memory challenge `secret`, TLS client config for `get`. Embeds `web/decrypt.html`. |
| `web/decrypt.html` | Browser-side WebCrypto decryption. **Must mirror the SFS1 format in `crypto.go` exactly.** Shows a CLI hint on 401 (allowlisted). |
| `main.go` | CLI dispatch: `add`, `serve`, `ls`, `rm`, `get`, `keygen`, `allow`. |
| `crypto_test.go`, `allowlist_test.go`, `tor_test.go` | Round-trip/tamper/truncation; challenge round-trip/rejection; SOCKS5 handshake + control parsing. |

## SFS1 container format (the load-bearing invariant)

```
header = magic "SFS1"[4] | noncePrefix[8] | plaintextSize[8 big-endian]
frame* = ctLen[4 big-endian] | ciphertext(ctLen)   // AES-256-GCM, tag appended
```

Per frame: nonce = `noncePrefix || counter[4 BE]`; AAD = `counter[4 BE]`;
plaintext chunk ≤ 64 KiB. The header's plaintext size lets the decryptor detect
truncation/extension; the per-frame counter (as nonce tail + AAD) blocks
reordering and duplication.

**If you change this format, you must update `web/decrypt.html` in lockstep** —
the browser re-implements the exact same scheme with `crypto.subtle`. There is
no version negotiation; the magic is `SFS1`. Bump the magic if the format
changes and handle both, or accept that old links break.

## Request flow

- `GET /d/<id>?t=<token>` → `Store.Peek` (validates token/expiry/count, does NOT
  consume) → serves `decrypt.html` with a strict CSP. The page reads the key
  from `location.hash`, fetches `/raw`, decrypts locally.
- `GET /challenge/<id>?t=<token>` → `Store.Peek` then `makeChallenge` → returns
  a `nonce.expiry.hmac` token. Does NOT consume a download.
- `GET /raw/<id>?t=<token>[&c=&pk=&sig=]` → `Store.Peek`; if the share is
  `restricted()`, require a valid challenge-response (`s.authorized`) or reply
  401 with `WWW-Authenticate: SFS-Ed25519`; then `Store.Claim` (consumes one
  download) → streams ciphertext with `X-Filename` / `X-Content-Type` headers.

Unknown id and bad token both return 404 (don't leak which IDs exist); expired/
exhausted returns 410; allowlisted-but-unauthenticated returns 401.

## Allowlist (challenge-response)

`--to names/keys` on `add` records base64url Ed25519 public keys in
`Share.Recipients`. Challenges are **stateless**: the server holds only an
in-memory random `secret` and signs `HMAC(secret, id || nonce || expiry)`, so it
needn't remember issued challenges (they expire in 2 min). The recipient signs
the raw nonce; `authorizeRecipient` checks the pubkey is allowlisted (constant
time) and `ed25519.Verify`s the signature. Restarting `serve` rotates the secret
and invalidates outstanding challenges — harmless (clients just re-fetch one).
Allowlisted shares are CLI-only by design; don't add private-key handling to the
browser page.

## Tor (opt-in, needs the `tor` daemon)

`serve --tor` → `publishOnion` dials the Tor control port, authenticates
(NULL/COOKIE/SAFECOOKIE, or `--tor-password`), and `ADD_ONION NEW:ED25519-V3
Flags=DiscardPK Port=80,127.0.0.1:<localport>`. The control connection is held
open for the onion's lifetime (it's ephemeral). Behind Tor we serve plaintext
HTTP locally — Tor is the encrypted/authenticated transport — and `baseURL`
becomes `http://<onion>`. `get --tor`/`--socks` (and any `.onion` link) routes
via the stdlib `socks5Dialer` (no-auth CONNECT, domain ATYP so Tor resolves).
Tor paths are unit-tested against mocks and have also been validated live on
this box (tor 0.4.9.8): real ephemeral v3 onion published + open and allowlisted
shares fetched over Tor, byte-identical. To reproduce, the daemon needs a
control port — this box's `/etc/tor/torrc` has `ControlPort 9051` +
`HashedControlPassword`, so run `serve --tor --tor-password <pw>` (cookie auth
also works if the user can read Tor's cookie file).

## Conventions / gotchas

- Tokens, IDs, and keys are random bytes via `randToken` / `newKey`, encoded
  `base64.RawURLEncoding`. Token comparison uses `subtle.ConstantTimeCompare`.
- The key is generated in `add`, embedded in the printed link, then discarded —
  never written to the manifest. Don't add it to `Share`.
- `sfs-data/` holds private keys + bearer tokens; it's git-ignored. Never commit
  it. Tests must not write there (they use in-memory buffers).
- Self-signed cert means `sfs get` needs `--insecure`; the error message hints
  this. Don't default `InsecureSkipVerify` to true.

## Verify

```sh
go vet ./... && go test ./... && go build -o sfs .
# end-to-end (plaintext, local):
./sfs serve --public localhost:8443 --http &      # then:
./sfs add README.md                                # copy the printed link
./sfs get '<link>' -o /tmp/out && diff README.md /tmp/out
```

## Backup

Remote Git backup is required for this project. Remote `origin` is
`github.com/steve-berlin/steves-p2p-filehosting` (public, AGPL-3.0). Push there
after substantive changes. Commits are authored **solely as steve-berlin** (no
co-author trailer) per the user's instruction. Never commit `sfs-data/` or
`*.pem`.

## Roadmap

Done: Tor hidden-service + SOCKS5 transport (opt-in); public-key recipient
allowlist (challenge-response). Deferred, by design: WebRTC / self-hosted tunnel
transports; per-recipient sealing (X25519, file decryptable only by one key);
encrypted filenames/metadata; streaming browser decrypt to disk.
