# concord-kite

`main` mirrors [concord-net/concord](https://github.com/concord-net/concord) and carries no changes.

`kite` holds one workflow, `kernel`, which builds upstream's Android library (arm64-v8a)
unmodified every six hours and publishes it as a `kernel-<sha>` release for LineCat's in-app
kernel updater. Each release carries:

- `libconcord-arm64.so`
- `api.json`: upstream `schema/api.json` at that commit, which the app compares with its own
- `kernel.json`: upstream commit, protocol version and SHA-256 of each file
- `kernel.json.sig`: Ed25519 signature of `kernel.json`, when `KERNEL_SIGNING_KEY` is set

Secrets: `KERNEL_SIGNING_KEY` (Ed25519 private key, PEM) and, to mirror `main`,
`SYNC_TOKEN` (fine-grained token on this repository with Contents and Workflows write).
