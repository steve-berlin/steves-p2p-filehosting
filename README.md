# sfs — secure no-domain file host

Hand a file to a remote person securely, without owning a domain. The "server"
is just the machine running `sfs`. Files are **end-to-end encrypted**: the
decryption key lives only inside the share link, so the server stores ciphertext
it cannot itself read.

- **One static binary, zero dependencies.** Pure Go standard library.
- **End-to-end encrypted.** Per-file AES-256-GCM key, carried in the link's `#`
  fragment — which browsers never transmit to the server.
- **One-time, expiring links.** Unguessable bearer tokens with a download limit
  (default: one download) and an expiry (default: 24h).
- **No accounts for recipients.** They click a link; their browser decrypts
  locally. Or they use `sfs get` from the CLI.
- **Optional recipient allowlist.** Restrict a share to specific people by their
  Ed25519 public key; they prove identity with a signed challenge.
- **Optional Tor.** Serve a `.onion` and/or download over Tor with a `--tor`
  flag — on or off, per invocation.

## How it works

```
        operator (you)                         recipient
 ┌──────────────────────────┐           ┌──────────────────────┐
 │ sfs add report.pdf       │           │ opens link in browser │
 │  → encrypts with a fresh │  link     │  → fetches ciphertext  │
 │    random key K          │ ───────►  │  → decrypts with K     │
 │  → stores ciphertext     │ (private  │    (from #fragment)    │
 │  → prints link w/ K in # │  channel) │  → file downloads      │
 └──────────────────────────┘           └──────────────────────┘
        sfs serve  (HTTPS, direct IP:port)
```

The server never receives `K`: by web convention the part of a URL after `#` is
not sent in HTTP requests. The server holds only the ciphertext and metadata.

## Quick start

```sh
go build -o sfs .

# 1. Run the server (HTTPS, self-signed cert auto-generated on first run).
#    --public is the address recipients will use to reach this machine.
./sfs serve --public 203.0.113.5:8443 &

# 2. Publish a file. Prints the share link to stdout.
./sfs add report.pdf --expiry 48h --max 1

# 3. Send that link to the recipient over a PRIVATE channel (Signal, in person…).
#    They open it in a browser, or fetch it from the CLI:
./sfs get 'https://203.0.113.5:8443/d/<id>?t=<token>#k=<key>' --insecure -o report.pdf
```

For a quick local trial without TLS warnings, use `--http` and `localhost`:

```sh
./sfs serve --public localhost:8443 --http &
./sfs add ./somefile
```

## Commands

| Command | Purpose |
|---|---|
| `sfs serve [--addr :8443] [--public host:port] [--data DIR] [--http] [--tor]` | Run the host. |
| `sfs add <file> [--expiry 24h] [--max 1] [--to names/keys] [--host URL] [--data DIR]` | Encrypt + publish a file; print its link. |
| `sfs ls [--data DIR]` | List active shares. |
| `sfs rm <id> [--data DIR]` | Revoke a share (delete ciphertext + record). |
| `sfs get <link> [-o out] [--insecure] [--identity key] [--tor] [--socks host:port]` | Recipient-side download + decrypt (no browser). |
| `sfs keygen [-o identityfile]` | Generate an Ed25519 identity; print its public key. |
| `sfs allow add <name> <pubkey> \| ls \| rm <name>` | Manage the recipient allowlist. |

`--max 0` means unlimited downloads; `--expiry 0` means no expiry.

## Recipient allowlist (restrict who can download)

By default a link is a bearer credential — anyone holding it can fetch. To
restrict a share to specific people, use **Ed25519 keys**:

```sh
# Recipient: make an identity, send the printed public key to the operator.
sfs keygen -o my-id                       # prints your public key

# Operator: register that key, then publish a share restricted to it.
sfs allow add alice <alice-public-key>
sfs add secret.zip --to alice             # only alice can download

# Recipient: download using their private key.
sfs get '<link>' --identity my-id -o secret.zip
```

On download the server sends a random challenge; the recipient signs it with
their private key and the server verifies the signature against the share's
allowlist. The private key never leaves the recipient's machine. A leaked link
is useless to anyone not on the allowlist. **Allowlisted shares are CLI-only**
(the browser page will tell recipients to use `sfs get --identity`), so a private
key is never pasted into a web page.

## Tor (optional, per invocation)

Toggle Tor on or off whenever you like with `--tor`. It needs a running `tor`
daemon; nothing is routed through Tor unless you ask.

```sh
# Serve as a .onion (needs tor with a ControlPort; ephemeral v3 address).
sfs serve --tor                           # prints http://<onion>.onion
sfs add file.bin                          # link now uses the .onion

# Download over Tor (routes through Tor's SOCKS5 proxy, default 127.0.0.1:9050).
sfs get '<onion-link>' --tor -o file.bin  # .onion links auto-route via Tor
```

Serving needs Tor's control port (default `127.0.0.1:9051`, cookie/NULL/SAFECOOKIE
auth, or `--tor-password`). Behind Tor, sfs serves plaintext HTTP locally — Tor
itself provides the encrypted, authenticated `.onion` transport. Override the
proxy with `--socks host:port`.

## Connectivity (no domain)

`sfs` listens on a direct **IP:port**. To reach it from outside your LAN, you
typically forward that port on your router/firewall to this machine, then give
recipients `https://<your-public-ip>:<port>`. On a VPS, just open the port.

Tor is supported as an opt-in transport (see above). WebRTC hole-punching and a
self-hosted tunnel are intentionally **not** in this version; the code is
structured so they can be layered on later.

## Security model

**What's protected.** File *contents* are encrypted end-to-end. Someone who
steals the server's disk gets ciphertext only — the key was never stored. A
network eavesdropper sees only ciphertext.

**Why TLS is still on by default.** The recipient's browser runs the decryption
page served by this host. A man-in-the-middle who could rewrite that page could
steal the key. TLS protects the page's integrity. The cert is self-signed
(there's no domain), so `serve` prints its **SHA-256 fingerprint** — relay it to
the recipient out-of-band so they can verify it on first use. Use `--http` only
on a trusted LAN.

**The link is a bearer credential.** Anyone holding a live link can fetch the
file until it expires or hits its download limit. **Share links over a private
channel.** Use `--max 1` (the default) so a link self-destructs after one use,
and revoke unused shares with `sfs rm`.

### Known limitations (this version)

- Filenames and content-types are stored in the manifest in **plaintext**
  (metadata, not file contents). Encrypting metadata is future work.
- The browser decrypt page buffers the file in memory; very large files are
  better fetched with `sfs get`, which streams to disk.
- For an **open** (non-allowlisted) share, the link is a bearer credential: it
  works for anyone holding it until it expires. Use `--to` to restrict it.

## Data directory

Everything lives under `./sfs-data/` (override with `--data`):

```
sfs-data/
  blobs/<id>       encrypted file containers (SFS1 format)
  manifest.json    share records (no keys)
  allowlist.json   recipient name -> public key
  config.json      public base URL for links
  cert.pem key.pem self-signed TLS material
```

This directory contains private keys and bearer tokens — it is git-ignored and
must not be committed or shared.

## Development

```sh
go vet ./...
go test ./...      # crypto, allowlist/challenge, and SOCKS5 handshake tests
go build -o sfs .
```

No third-party modules — `go.mod` has no `require` block.
