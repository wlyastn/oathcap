# oathcap

Saves a web page together with a proof that it came from that site's server at a
given time. Anyone with the notary's public key can check the proof offline.
Built on [TLSNotary](https://tlsnotary.org).

During a capture, a notary takes part in the TLS connection to the site and signs
a record of it. The notary never sees the page content.

## Build

```sh
cargo build --release
```

rustup installs the Rust version pinned in `rust-toolchain.toml`. The first build
downloads TLSNotary from GitHub and takes a few minutes.

## Use

Create a notary key and start a notary. The notary prints its public key on
startup. Give that key to anyone who will verify your captures.

```sh
oathcap keygen notary.key
oathcap notary --key notary.key --listen 127.0.0.1:7047
```

Capture a page:

```sh
oathcap capture https://www.usa.gov/ -o usa.oathcap --notary 127.0.0.1:7047
```

Verify a capture. Pass the public key of each notary you accept. `--body` saves
the page as the server sent it.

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

Pages that return an error are saved as well. A capture with status 404 shows the
server returned "not found" for that URL at that time.

## Who to trust

A capture shows that a notary signed it. Whether anyone believes it depends on
whether they trust that notary. If you run the notary for your own captures,
readers have to take your word for it. Use a notary run by a person or
organization your readers already trust, and keep the key file private.

The time in a capture comes from the notary's clock.

## Limits

- TLS 1.2 only. Sites that accept only TLS 1.3 refuse the connection, and the
  error mentions `ProtocolVersion`. TLSNotary has no plans for TLS 1.3 yet.
- Each capture is one uncompressed `GET` request over HTTP/1.1. Images, scripts
  and stylesheets on the page are not captured.
- Larger pages take disproportionately longer. With the notary on the same
  machine, a 48 KB page took 2.4 s, 150 KB took 9.3 s, 390 KB took about 40 s and
  1.5 MB took 5 minutes. A notary on another machine adds network time.
- Pages over 2 MiB need a higher `--max-recv-kib`. The notary also has its own
  limit, 4 MiB by default.
- Some sites, such as cdc.gov and sec.gov, block automated requests and return an
  error page instead of the content.

TLSNotary hasn't reached 1.0 and still makes breaking changes. oathcap is pinned
to one version of it. Each `.oathcap` file records which file format version
wrote it.
