# oathcap

Capture a web page with a cryptographic proof that the site's own server sent
it, and check that proof offline. Built on [TLSNotary](https://tlsnotary.org).

A notary joins the TLS session through multi-party computation, so it never sees
the page, and signs what happened. Anyone holding the notary's public key can
verify the capture later. They don't need to trust you, only the notary.

## Build

```sh
cargo build --release
```

rustup installs the pinned toolchain from `rust-toolchain.toml`. The first build
fetches TLSNotary from GitHub and takes a few minutes.

## Use

Run a notary. It prints its public key, which verifiers need.

```sh
oathcap keygen notary.key
oathcap notary --key notary.key --listen 127.0.0.1:7047
```

Capture a page through it:

```sh
oathcap capture https://www.usa.gov/ -o usa.oathcap --notary 127.0.0.1:7047
```

Verify, naming the notary keys you trust. `--body` writes the proven page.

```sh
oathcap verify usa.oathcap --notary-key 04a1b2... --body usa.html
```

```
verified   https://www.usa.gov/
status     200
time       2026-12-15T13:46:53+00:00
notary     04a1b2...
body       47765 bytes
```

Error pages are captured too, so a 404 proves a page was gone at that time.

## Trust

A proof is only as good as the notary. If you run the notary that signed your own
capture, a skeptic has to trust you. Use a notary run by someone your readers
trust, and don't share its key file. The time in a proof comes from the notary's
clock.

## Limits

- TLS 1.2 only. A site that only accepts TLS 1.3 fails with a `ProtocolVersion`
  alert. TLSNotary has no plans for TLS 1.3 yet.
- One `GET` over HTTP/1.1, uncompressed. Images, scripts and styles aren't
  captured.
- Capture time grows faster than page size. On one machine with a local notary:
  48 KB took 2.4 s, 150 KB took 9.3 s, 390 KB took about 40 s and 1.5 MB took
  5 minutes. A remote notary adds network time on top.
- Responses over 2 MiB need `--max-recv-kib`, and the notary has its own limit,
  4 MiB by default.
- Some sites (cdc.gov, sec.gov) block automated requests before TLS matters.

TLSNotary is pre-1.0. oathcap pins one commit of it, and `.oathcap` files carry a
format version so later builds can tell old files apart.
