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
time       2026-12-15T14:55:07+00:00  (notary)
timestamp  2026-12-15T14:55:09+00:00  (CN=DigiCert SHA256 RSA4096 Timestamp Responder 2026 1,O=DigiCert\, Inc.,C=US)
notary     04a1b2...
body       47765 bytes
```

Pages that return an error are saved as well. A capture with status 404 shows the
server returned "not found" for that URL at that time.

## Watch pages for changes

`watch` captures a list of pages into an archive folder. Each capture is verified
before it's saved, and compared with the previous one.

```sh
oathcap watch https://www.usa.gov/ https://www.timeanddate.com/worldclock/ \
  --archive archive --notary-key 04a1b2... --every 6h
```

```
https://www.usa.gov/  200  unchanged  archive/www.usa.gov/root-8a5edab2/20261215T142342Z.oathcap
https://www.timeanddate.com/worldclock/  200  CHANGED, +40 -40 lines  archive/www.timeanddate.com/worldclock-6aea3e9c/20261215T142626Z.oathcap
```

Without `--every` it captures each page once and exits. With it, it keeps going
until you press Ctrl-C. The shortest interval is 5 minutes. For a long list, put
the URLs in a file, one per line, and pass `--urls-file`. A failed capture is
retried twice, after 15 seconds and then 60 seconds, and then reported as
`FAILED`.

Every capture is kept, including unchanged ones. An unchanged capture is still
useful: it shows the page said the same thing at that later time.

Changes are judged on the page's readable text: what's left after removing tags,
scripts and styles. Many sites change their HTML on every request, for example
security tokens or ad code, without changing anything a reader sees.

List the versions of a page:

```sh
oathcap history https://www.timeanddate.com/worldclock/ --archive archive --notary-key 04a1b2...
```

```
2026-12-15T14:25:47+00:00  200     68357 bytes  first  20261215T142547Z.oathcap
2026-12-15T14:26:26+00:00  200     69127 bytes  CHANGED, +40 -40 lines  20261215T142626Z.oathcap
```

Show what changed between two captures. Add `--source` to compare the HTML
instead of the readable text.

```sh
oathcap diff archive/www.timeanddate.com/worldclock-6aea3e9c/20261215T142547Z.oathcap \
  archive/www.timeanddate.com/worldclock-6aea3e9c/20261215T142626Z.oathcap --notary-key 04a1b2...
```

```
@@ -100,9 +100,9 @@
-[New York]Tue 9:25:47am
-[London]Tue 2:25:47pm
+[New York]Tue 9:26:26am
+[London]Tue 2:26:26pm
```

`history` and `diff` verify every file they read. A file that fails verification
is listed as `INVALID` with the reason.

## Who to trust

A capture shows that a notary signed it. Whether anyone believes it depends on
whether they trust that notary. If you run the notary for your own captures,
readers have to take your word for it. Use a notary run by a person or
organization your readers already trust, and keep the key file private.

## Timestamps

A capture has two times. The notary records when the TLS connection started.
After the capture, oathcap sends the file's SHA-256 hash to a timestamp
authority, which signs the hash together with its own time (RFC 3161). That
second time doesn't depend on the notary, so a notary with a wrong or dishonest
clock can't move a capture into the past. Verification fails if the notary's
time is more than 5 minutes after the authority's.

The default authority is DigiCert's free service at
`http://timestamp.digicert.com`. Only the hash leaves your machine, not the page.
oathcap ships DigiCert's root certificate, so verifying needs no network access.
The token adds about 6 KB to each file.

To use a different authority, pass `--tsa` with its http URL and `--tsa-root`
with its root certificate, both when capturing and when verifying. `--tsa-root`
takes DER or PEM. To skip timestamps, pass `--no-timestamp`.

If the authority can't be reached, the capture is still saved, with a warning.
`history` marks each capture `stamped` or `unstamped`.

## Verify in a browser

`web/` is a static page that verifies a .oathcap file without installing anything.
Paste the notary keys you trust, drop the file in, and it shows the URL, status,
notary time, timestamp and the captured page. The file stays in the page. For
timestamps it trusts only the bundled DigiCert root, so a capture stamped by
another authority verifies with the CLI only.

To build it you need `wasm-bindgen-cli` at the same version as the `wasm-bindgen`
crate in `Cargo.lock`, and a clang that can target WebAssembly. Apple's can't, and
Homebrew's LLVM no longer installs on macOS 14. The prebuilt clang in
[wasi-sdk](https://github.com/WebAssembly/wasi-sdk/releases) works:

```sh
cargo install wasm-bindgen-cli --version 0.2.130
CC_wasm32_unknown_unknown=~/.local/opt/wasi-sdk-35.0-arm64-macos/bin/clang web/build.sh
python3 -m http.server -d web
```

The output is a 1.6 MB `.wasm` file and a small JavaScript loader in `web/pkg`.
Then open http://localhost:8000. Browsers won't load the WebAssembly from a
`file://` URL. Any static host works the same way. The captured page shows as it
was captured: its images, styles and scripts came from other requests, so they
aren't in the proof and the page doesn't load them.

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
