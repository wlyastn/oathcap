# oathcap

Saves a web page together with a proof that it came from that site's server at a
given time. Anyone with the notary's public key can check the proof offline.
Built on [TLSNotary](https://tlsnotary.org).

Meant for pages that get quietly edited or taken down, where a screenshot is easy
to dismiss. During a capture, a notary takes part in the TLS connection to the
site and signs a record of it. The notary never sees the page content.

Check a capture in your browser: https://wlyastn.github.io/oathcap/

## Build

```sh
cargo build --release
```

The first build downloads TLSNotary and takes a few minutes.

## Use

Create a notary key and start a notary. It prints its public key on startup.
Give that key to anyone who will verify your captures.

```sh
oathcap keygen notary.key
oathcap notary --key notary.key --listen 127.0.0.1:7047
```

Capture a page:

```sh
oathcap capture https://www.usa.gov/ -o usa.oathcap --notary 127.0.0.1:7047
```

Verify it with the public key of each notary you accept. `--body` saves the page
as the server sent it.

```sh
oathcap verify usa.oathcap --notary-key 04a1b2... --body usa.html
```

```
verified   https://www.usa.gov/
status     200
notary     04a1b2...
  time       2026-12-15T14:55:07+00:00
  timestamp  2026-12-15T14:55:09+00:00  (CN=DigiCert SHA256 RSA4096 Timestamp Responder 2026 1,O=DigiCert\, Inc.,C=US)
body       47765 bytes
```

Error pages are saved too, with their status.

## Watch pages for changes

`watch` captures a list of pages into an archive folder, verifies each capture
and compares it with the previous one.

```sh
oathcap watch https://www.usa.gov/ https://www.timeanddate.com/worldclock/ \
  --archive archive --notary-key 04a1b2... --every 6h
```

```
https://www.usa.gov/  200  unchanged  archive/www.usa.gov/root-8a5edab2/20261215T142342Z.oathcap
https://www.timeanddate.com/worldclock/  200  CHANGED, +40 -40 lines  archive/www.timeanddate.com/worldclock-6aea3e9c/20261215T142626Z.oathcap
```

- Without `--every` it runs once. With it, it runs until Ctrl-C. The shortest
  interval is 5 minutes.
- `--urls-file` reads URLs from a file, one per line.
- A failed capture is retried after 15 and 60 seconds, then reported as `FAILED`.
- Unchanged captures are kept too, as proof the page still said the same thing.
- Changes are judged on readable text, ignoring tags, scripts and styles, which
  many sites change on every request.

List the versions of a page:

```sh
oathcap history https://www.timeanddate.com/worldclock/ --archive archive --notary-key 04a1b2...
```

```
2026-12-15T14:25:47+00:00  200     68357 bytes  1 notary  unstamped  first  20261215T142547Z.oathcap
2026-12-15T14:26:26+00:00  200     69127 bytes  1 notary  unstamped  CHANGED, +40 -40 lines  20261215T142626Z.oathcap
```

Show what changed between two captures. `--source` compares the HTML instead.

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

`history` and `diff` verify every file they read and mark failures `INVALID`
with the reason.

## Example: watching terms of service

[examples/terms.txt](examples/terms.txt) lists the terms of eleven services,
including Apple, X, Netflix and Slack, and five government pages. A round takes
about 5 minutes on a GitHub runner and adds about 2 MB to the archive:

```sh
oathcap watch --urls-file examples/terms.txt --archive archive --notary-key 04a1b2...
```

[.github/workflows/watch-terms.yml](.github/workflows/watch-terms.yml) runs it
every Monday and commits the captures to the `archive` branch, with the run's
summary as the commit message. To run it in your own copy:

1. `oathcap keygen notary.key`, and put the public key it prints in the
   workflow's `NOTARY_PUBLIC_KEY`.
2. `gh secret set NOTARY_KEY < notary.key`
3. Create an empty `archive` branch.

## Trust

A capture is only as believable as its notary. If you run the notary yourself,
readers have to take your word for it, since you could run a modified notary
that signs anything. Use one run by someone your readers already trust, and keep
the key file private.

There's no public notary. For now that means asking someone to run
`oathcap notary` and publish their public key.

The `archive` branch has the same limit: its notary runs next to the capture,
with a key only the repo owner holds. Treat it as a working example.

### More than one notary

oathcap fetches the page once through each notary and keeps every proof in one
file:

```sh
oathcap capture https://www.usa.gov/ -o usa.oathcap \
  --notary notary.example.org:7047 --notary 127.0.0.1:7047
```

`--require` says how many of the keys you pass must have signed it:

```sh
oathcap verify usa.oathcap --notary-key 04a1b2... --notary-key 04c3d4... --require 2
```

```
verified   https://www.usa.gov/
status     200
notary     04a1b2...
  time       2026-12-22T14:58:53+00:00
  timestamp  2026-12-22T14:58:58+00:00  (CN=DigiCert SHA256 RSA4096 Timestamp Responder 2026 1,O=DigiCert\, Inc.,C=US)
notary     04c3d4...
  time       2026-12-22T14:58:56+00:00
  timestamp  2026-12-22T14:58:58+00:00  (CN=DigiCert SHA256 RSA4096 Timestamp Responder 2026 1,O=DigiCert\, Inc.,C=US)
body       47948 bytes, identical from every notary
```

- A proof from a notary you trust that fails verification fails the whole file.
- Notaries you didn't pass are listed as `untrusted` and not counted.
- A page that changes on every request can differ between notaries. `verify`
  says how many lines differ and shows the first trusted notary's body.
- If a notary can't be reached, `capture` and `watch` keep the other proofs and
  print a warning.

## Timestamps

A capture records two times:

1. The notary's, when the TLS connection started.
2. A timestamp authority's (RFC 3161). oathcap sends it the file's SHA-256 hash
   after the capture, so it never sees the page.

A notary with a wrong or dishonest clock can't backdate a capture: verification
fails if the notary's time is more than 5 minutes after the authority's.

The default authority is DigiCert's free service. oathcap ships its root
certificate, so verifying works offline. The token adds about 6 KB per file.

- `--tsa <url>` uses another authority (http only). Pass `--tsa-root` with its
  root certificate, DER or PEM, when capturing and verifying.
- `--no-timestamp` skips it.
- If the authority can't be reached, the capture is saved unstamped with a
  warning.

## Verify in browser

https://wlyastn.github.io/oathcap/ verifies a file without installing anything.
Paste the notary keys you trust and drop the file in. The file stays on your
machine. Only the bundled DigiCert root is trusted for timestamps, so captures
stamped by another authority need the CLI.

The captured page shows without its images, styles, scripts and embedded pages.
They aren't in the proof, so the page doesn't fetch them. Resource hints like
`preconnect` are removed too.

To build it yourself you need `wasm-bindgen-cli` at the version in `Cargo.lock`
and a clang that can target WebAssembly, such as the one in
[wasi-sdk](https://github.com/WebAssembly/wasi-sdk/releases):

```sh
cargo install wasm-bindgen-cli --version 0.2.130
CC_wasm32_unknown_unknown=/path/to/wasi-sdk/bin/clang web/build.sh
python3 -m http.server -d web
```

Then open http://localhost:8000. Browsers won't load it from a `file://` URL.

## Limits

- TLS 1.2 or 1.3, with AES-128-GCM. 1.2 is tried first since it's 15 to 20%
  faster.
- One uncompressed `GET` over HTTP/1.1 per capture. Images, scripts and
  stylesheets aren't captured.
- Large pages are slow. With a local notary, 48 KB took 2.4 s, 150 KB 9.3 s,
  390 KB about 40 s and 1.5 MB 5 minutes.
- Pages over 2 MiB need a higher `--max-recv-kib`. The notary's own limit is
  4 MiB by default.
- Sites that block bots return an error page, and that's what gets captured.
- A notary and the machine capturing through it need the same oathcap version.
  Newer builds verify every older file, but older builds can't read newer ones.

## License

MIT or Apache-2.0, at your option. See [LICENSE-MIT](LICENSE-MIT) and
[LICENSE-APACHE](LICENSE-APACHE).
