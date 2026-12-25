# tsapprove

`tsapprove` is a local command approval service. See [SPEC.md](SPEC.md) for its security model and [packaging/README.md](packaging/README.md) for setup and service installation.

## Download a release

Release archives include `tsapprove`, `tsapproved` (the compatibility command), `tsapprove-ui`, and the third-party license notices. Linux and macOS builds are available for amd64 and arm64. The setup flow installs the daemon and UI.

Choose the archive for your system and verify its SHA-256 checksum before extracting:

```sh
# Set VERSION to a published tag, for example v1.2.3.
VERSION=v1.2.3
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)  TARGET=linux_amd64 ;;
  Linux-aarch64|Linux-arm64) TARGET=linux_arm64 ;;
  Darwin-x86_64) TARGET=darwin_amd64 ;;
  Darwin-arm64) TARGET=darwin_arm64 ;;
  *) echo "Unsupported operating system or architecture" >&2; exit 1 ;;
esac
ARCHIVE="tsapprove_${VERSION}_${TARGET}.tar.gz"
BASE="https://github.com/rygwdn/tsapprove/releases/download/${VERSION}"
curl -fLO "${BASE}/${ARCHIVE}"
curl -fLO "${BASE}/${ARCHIVE}.sha256"
shasum -a 256 -c "${ARCHIVE}.sha256"  # macOS; use sha256sum -c on Linux
mkdir -p "tsapprove-${VERSION}"
tar -xzf "$ARCHIVE" -C "tsapprove-${VERSION}"
```

The checksum file is published beside each archive; `SHA256SUMS` in the release contains all archive checksums plus per-binary checksums (verify those after extracting, their paths are archive-prefixed). After extracting, `tsapprove version -buildinfo` in the archive directory prints the stamped provenance — its `commit` must match the tagged commit and its `sha256` field the file's own checksum (see SPEC.md §6 "Release provenance"). The archive extracts into a versioned directory containing three executables. Install them somewhere on your `PATH`, for example:

```sh
sudo install -m 0755 "tsapprove-${VERSION}/${ARCHIVE%.tar.gz}/tsapprove" /usr/local/bin/tsapprove
sudo install -m 0755 "tsapprove-${VERSION}/${ARCHIVE%.tar.gz}/tsapproved" /usr/local/bin/tsapproved
sudo install -m 0755 "tsapprove-${VERSION}/${ARCHIVE%.tar.gz}/tsapprove-ui" /usr/local/bin/tsapprove-ui
```

Then follow the deliberate setup steps in [packaging/README.md](packaging/README.md). `tsapprove setup` performs system changes on an applying run: a root system install applies by default (`--apply` is accepted and implied), `--dry-run` is the read-only preview, and `--dev --prefix` staging needs an explicit `--apply`.

## Build and test from source

Go 1.27.5 and Dafny 4.11.0 are required. Generate the verified Go kernel, then run daemon and UI tests:

```sh
bash daemon/run.sh
go -C ui vet ./...
go -C ui test -race -count=1 ./...
bash daemon/e2e-single-binary.sh
```

The kernel output is generated under `daemon/internal/coregen/` and is ignored by Git.
