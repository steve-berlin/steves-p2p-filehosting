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
| `store.go` | `Store`: JSON manifest + `config.json`, mutex-guarded, atomic writes. `Share` record. Link assembly. |
| `server.go` | HTTP handlers (`/d/`, `/raw/`), self-signed cert auto-gen, TLS client config for `get`. Embeds `web/decrypt.html`. |
| `web/decrypt.html` | Browser-side WebCrypto decryption. **Must mirror the SFS1 format in `crypto.go` exactly.** |
| `main.go` | CLI dispatch: `add`, `serve`, `ls`, `rm`, `get`. |
| `crypto_test.go` | Round-trip / wrong-key / tamper / truncation tests. |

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
- `GET /raw/<id>?t=<token>` → `Store.Claim` (validates AND consumes one
  download, persists counter) → streams the ciphertext with `X-Filename` /
  `X-Content-Type` headers.

Unknown id and bad token both return 404 (don't leak which IDs exist); expired/
exhausted returns 410.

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

Remote Git backup is required for this project. The user will supply the remote
URL; until then commits are local. Once set: `git remote add origin <url>` and
push. Never commit `sfs-data/` or `*.pem`.

## Roadmap (deferred, by design)

Tor hidden service / WebRTC / tunnel transports; public-key recipient allowlist;
encrypted filenames/metadata; streaming browser decrypt to disk.
