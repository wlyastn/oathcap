# oathcap archive

Weekly captures of the pages in `examples/terms.txt` on `main`, written by the
`watch terms` workflow. Each `.oathcap` file is signed by this notary key:

```
040272627936f6faf9b7527d786c74f8a41f411ee3b2e74a26866b5a5c468cc5b5e338bbf98f234918344790ff74f510f6f3f312f7c0570068ad67915d63af29e5
```

Each commit message lists what changed in that run. To see the change itself:

```sh
oathcap history https://x.com/en/tos --archive archive --notary-key 0402...
oathcap diff <older>.oathcap <newer>.oathcap --notary-key 0402...
```
