# oathcap

Saves a web page together with a proof that it came from that site's server at a
given time. Anyone with the notary's public key can check the proof offline.
Built on [TLSNotary](https://tlsnotary.org).

Meant for pages that get quietly edited or taken down, where a screenshot is easy
to dismiss.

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
notary     04a1b2...
  time       2026-12-15T14:55:07+00:00
  timestamp  2026-12-15T14:55:09+00:00  (CN=DigiCert SHA256 RSA4096 Timestamp Responder 2026 1,O=DigiCert\, Inc.,C=US)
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

- Without `--every` it captures each page once and exits. With it, it keeps going
  until you press Ctrl-C. The shortest interval is 5 minutes.
- `--urls-file` reads the URLs from a file, one per line.
- A failed capture is retried after 15 seconds and again after 60, then reported
  as `FAILED`.

Every capture is kept, including unchanged ones, since those show the page still
said the same thing later on.

Changes are judged on the page's readable text, what's left after removing tags,
scripts and styles. Plenty of sites change their HTML on every request (security
tokens, ad code) without changing anything a reader sees.

List the versions of a page:

```sh
oathcap history https://www.timeanddate.com/worldclock/ --archive archive --notary-key 04a1b2...
```

```
2026-12-15T14:25:47+00:00  200     68357 bytes  1 notary  unstamped  first  20261215T142547Z.oathcap
2026-12-15T14:26:26+00:00  200     69127 bytes  1 notary  unstamped  CHANGED, +40 -40 lines  20261215T142626Z.oathcap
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

## Example: watching terms of service

[examples/terms.txt](examples/terms.txt) lists the terms of eleven services,
including Apple, X, Netflix and Slack, and five government pages. A round of all
16 takes about 5 minutes on a GitHub runner and adds about 2 MB to the archive:

```sh
oathcap watch --urls-file examples/terms.txt --archive archive --notary-key 04a1b2...
```

```
https://www.apple.com/legal/internet-services/itunes/us/terms.html  200  first capture  archive/www.apple.com/...
https://x.com/en/tos  200  first capture  archive/x.com/en-tos-a0121bed/20261216T140654Z.oathcap
https://www.epa.gov/climate-change  200  first capture  archive/www.epa.gov/climate-change-488b6498/20261216T140724Z.oathcap
```

[.github/workflows/watch-terms.yml](.github/workflows/watch-terms.yml) runs this
every Monday on GitHub Actions and commits the captures to the `archive` branch.
Each commit message is that run's summary, so changes show up in the branch log.
To run it in your own copy:

1. `oathcap keygen notary.key`, and put the public key it prints in the
   workflow's `NOTARY_PUBLIC_KEY`.
2. `gh secret set NOTARY_KEY < notary.key`
3. Create an empty `archive` branch.

A single `watch` round exits with an error if any page failed, so a failed
week shows up as a failed run.

## Trust

A capture shows that a notary signed it. Whether anyone believes it depends on
whether they trust that notary. If you run the notary for your own captures,
readers have to take your word for it, since you could run a modified notary
that signs whatever you give it. Use a notary run by a person or organization
your readers already trust, and keep the key file private.

oathcap doesn't ship with a public notary. For now that means asking someone to
run `oathcap notary` and publish their public key where your readers can see it.

The captures in the `archive` branch have the same limit. The workflow runs its
own notary next to the capture, and only the repo owner holds its key. Treat
them as a working example of the tool.

### More than one notary

A single TLS connection can only have one notary, so to get several signatures
oathcap fetches the page once through each notary, in turn, and keeps every
proof in one file:

```sh
oathcap capture https://www.usa.gov/ -o usa.oathcap \
  --notary notary.example.org:7047 --notary 127.0.0.1:7047
```

A reader who trusts either notary can check the file. `--require` says how many
of the keys you pass must have signed it:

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

- Every proof from a notary you trust has to verify. One that doesn't fails the
  whole file.
- Notaries you didn't pass are listed as `untrusted` and not counted.
- The notaries fetched the page a few seconds apart, so a page that changes on
  every request can differ between them. `verify` says so and how many lines of
  readable text differ. The body shown and saved is the first trusted notary's.
- If one notary can't be reached, `capture` and `watch` keep the proofs from
  the others and print a warning.

## Timestamps

A capture records two times:

1. The notary's time, when the TLS connection started.
2. A timestamp authority's time. After the capture, oathcap sends the file's
   SHA-256 hash to the authority, which signs it with its own time (RFC 3161).
   The authority only sees the hash.

The second time doesn't depend on the notary, so a notary with a wrong or
dishonest clock can't move a capture into the past. Verification fails if the
notary's time is more than 5 minutes after the authority's.

The default authority is DigiCert's free service at
`http://timestamp.digicert.com`. oathcap ships DigiCert's root certificate, so
verifying needs no network access. The token adds about 6 KB to each file.

Options:

- `--tsa <url>` uses a different authority (http only). Pass `--tsa-root` with
  its root certificate, DER or PEM, when capturing and when verifying.
- `--no-timestamp` skips it.

If the authority can't be reached, the capture is still saved, with a warning.
`history` marks each capture `stamped` or `unstamped`.

## Verify in browser

`web/` is a static page that verifies a .oathcap file without installing anything.
Paste the notary keys you trust, drop the file in, and it shows the URL, status,
notary time, timestamp and the captured page. The file stays in the page. For
timestamps it trusts only the bundled DigiCert root, so a capture stamped by
another authority verifies with the CLI only.

It's hosted at https://wlyastn.github.io/oathcap/, rebuilt from `main` on every
push. To build it yourself, you need `wasm-bindgen-cli` at the version in
`Cargo.lock` and a clang that can target WebAssembly. `build.sh` stops and says
so if yours can't. The one in
[wasi-sdk](https://github.com/WebAssembly/wasi-sdk/releases) can:

```sh
cargo install wasm-bindgen-cli --version 0.2.130
CC_wasm32_unknown_unknown=/path/to/wasi-sdk/bin/clang web/build.sh
python3 -m http.server -d web
```

Then open http://localhost:8000. It has to be served over http, browsers won't
load the WebAssembly from a `file://` URL. Any static host works too.

`node web/test/browser.mjs` checks the built page in headless Chrome, including
that a captured page can't fetch anything.

The captured page shows without its images, styles, scripts and embedded pages.
Those came from other requests, so they aren't in the proof and the page doesn't
fetch them. It also drops resource hints like `preconnect`, which would otherwise
open connections to trackers the page names. Save body gives the exact bytes.

## Limits

- TLS 1.2 or 1.3, with AES-128-GCM. Captures try TLS 1.2 first, which is 15 to
  20% faster, and switch to 1.3 when the site refuses 1.2.
- Each capture is one uncompressed `GET` request over HTTP/1.1. Images, scripts
  and stylesheets on the page are not captured.
- Larger pages take disproportionately longer. With the notary on the same
  machine, a 48 KB page took 2.4 s, 150 KB took 9.3 s, 390 KB took about 40 s and
  1.5 MB took 5 minutes. A notary on another machine adds network time.
- Pages over 2 MiB need a higher `--max-recv-kib`. The notary also has its own
  limit, 4 MiB by default.
- Sites that block automated requests return their error page, and that's what
  gets captured. Check the status and body before relying on a capture.

oathcap is pinned to one commit of TLSNotary, and a notary and the machine
capturing through it need builds on the same commit. Each `.oathcap` file
records which file format version wrote it. This build verifies every earlier
file, and the files it writes need this build or later.

## License

MIT or Apache-2.0, at your option. See [LICENSE-MIT](LICENSE-MIT) and
[LICENSE-APACHE](LICENSE-APACHE).
