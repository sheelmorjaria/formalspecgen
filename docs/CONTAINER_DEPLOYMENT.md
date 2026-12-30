# Reproducible dependency environments

This infrastructure package supports **Linux x86_64 base, Java, TLC and C/C++
dependency/discovery environments**, plus a Rust bundle-acquisition profile.
It does not qualify container execution or replace the native strict executor.
The security profile uses a separate hash-locked Semgrep runtime. Foundational
and core-proof images remain future packages; no `full`
profile is advertised.

These upgraded defaults are a draft qualification candidate. The previously
qualified versions remain in `environments/judges.baseline.lock.json`; use
`--lock environments/judges.baseline.lock.json` with a separate prefix to retain
that environment. See [judge upgrade qualification](JUDGE_UPGRADES.md).

## Shared installer

The version-controlled `environments/judges.lock.json` is the source for OpenJML
21.0.30, Prusti 2024-03-26-1504, Kani 0.69.0, Frama-C 34.0-Selenium, ESBMC 9.0.2,
and the TLA+ 1.8.0 distribution's download URLs, SHA-256 hashes and size limits.
The latter includes TLC, whose own version is captured during qualification. Native Ubuntu,
CI and Docker use the same standard-library installer:

```bash
python3 scripts/install_judges.py --profile java --profile architecture \
  --prefix "$HOME/.local/share/formalspecgen-judges" \
  --cache "$HOME/.cache/formalspecgen-judges"
```

Set `OPENJML_BIN=<prefix>/openjml-dist/openjml`,
`OPENJML_HOME=<prefix>/openjml-dist` and `TLC_JAR=<prefix>/tla2tools.jar` in the
operator-controlled launcher. TLC also needs a Java runtime. Use Ubuntu 24.04 for
the OpenJML binary distribution.

The installer rehashes downloads on every invocation, including warm caches.
`--offline` requires the SHA-256-named archives already in the cache; it never
attempts network access. Download/extraction failure does not publish a partial
tool directory. Repeated installation checks the installed file hashes and modes.
Changed or incomplete installations require a new prefix, not silent replacement.
The prefix and cache must be operator-owned and outside agent write access; run
one installer per prefix. The lock is trusted configuration. Installation receipts
record downloaded bytes and are **not** proof or environment qualification.

Additional native bundle profiles:

```bash
python3 scripts/install_judges.py --profile c-cpp --profile rust-bundles \
  --prefix "$HOME/.local/share/formalspecgen-native-judges" \
  --cache "$HOME/.cache/formalspecgen-judges"
```

The `c-cpp` profile installs `<prefix>/frama-package/bin/frama-c` and
`<prefix>/esbmc/release/bin/esbmc`. Set `FRAMAC_BIN` to the former and add the
latter's directory to `PATH`; ESBMC discovery uses `PATH`. The `rust-bundles` profile installs
`<prefix>/prusti/prusti-rustc` and
`<prefix>/kani/kani-0.69.0/bin/kani-driver`. `frama-c` selects Frama-C alone for CI.
ZIP and gzip-compressed tar payloads use bounded extraction without `extractall`.
For the pinned Frama-C Makeself release, the lock identifies the byte offset of
its embedded tar payload; the installer never executes its shell preamble.
Tar symlinks, device files, escaping paths and non-self hardlinks are rejected.
Frama-C's repeated self-hardlinks are accepted only after the regular file exists.

Rust bundles alone do not provision the Rust runtimes. Prusti needs the lock's
`nightly-2023-09-15` with `rustc-dev`, `llvm-tools-preview` and `rust-std`, plus Java.
Kani needs the exact toolchain recorded in its captured `rust-toolchain-version`.
CI retains its explicit Rustup provisioning and toolchain cache after the shared
bundle installation. This profile does not change an operator's existing Rustup
installation. Provision a runtime copy separately if a backend needs to add a
toolchain link inside its bundle; such a copy no longer matches the pristine
installation inventory. A repeated installer invocation deliberately rejects it.

The ESBMC 9.0.2 bundle is pinned identically in native, container and CI setup;
this upgrade branch removes the unpinned CI PPA installation.

## Container build and discovery

```bash
docker compose build java architecture
docker compose run --rm java formalspecgen doctor
docker compose run --rm architecture java -cp /opt/formalspecgen/judges/tla2tools.jar tlc2.TLC -help
docker compose run --rm java python -I -u -m mcp_server
docker compose build c-cpp
docker compose run --rm c-cpp formalspecgen doctor
docker compose build rust-bundles
```

Profiles can also be selected explicitly with `--profile java`. These services
are command/stdio workloads, not HTTP daemons; use `run --rm`, not `up -d`.
Docker Compose profiles select optional services as documented in the
[Compose profile guide](https://docs.docker.com/compose/how-tos/profiles/).

The Dockerfile pins the Ubuntu amd64 image digest and HTTPS CA bootstrap package,
uses the fixed Ubuntu archive
snapshot in `environments/ubuntu.snapshot`, and installs hash-locked Python
runtime and build dependencies. To refresh the Python locks intentionally:

```bash
uv pip compile pyproject.toml requirements-mcp.txt --python-version 3.12 \
  --python-platform x86_64-manylinux_2_39 --generate-hashes --no-header \
  --output-file environments/python.lock
uv pip compile environments/build.in --python-version 3.12 \
  --generate-hashes --no-header --output-file environments/build.lock
```

Review lock changes and requalify rather than refreshing during startup. The
[Ubuntu snapshot service](https://snapshot.ubuntu.com/) provides time-bound package
archives. Base bytes remain those of the pinned image; installed package versions
are recorded in `/opt/formalspecgen/system-packages.tsv` and
`/opt/formalspecgen/python-packages.txt`. This does not promise byte-reproducible
application wheels or indefinite mirror availability.

Compose retains separate named workspace and evidence volumes. Services run as
UID 10001 with read-only root filesystems, no network, dropped capabilities and
explicit outer memory/process limits. Provide inputs through an operator-managed
workspace mount when needed; do not mount private keys or the Docker socket.
Provider-backed workflows require a separately reviewed networking configuration;
the supplied discovery profile deliberately has no provider access.

## Qualification boundary

The image does **not** embed a qualified native claim wheel or an operator
deployment receipt. Qualified-native mode is required by default, so claim
production fails closed without that protected deployment. Doctor may report
missing backends or capabilities; discovery success is not proof acceptance.

Docker limits do not supply the delegated cgroup v2 subtree required by each
strict execution, and default namespace/seccomp rules can block Bubblewrap.
See [Docker's seccomp documentation](https://docs.docker.com/engine/security/seccomp/).
No privileged mode, host cgroup mount, sysctl change or sandbox bypass is included.
Qualify nested execution independently before using containers for production
verification. The existing provisioned native host remains the strict execution
deployment. This package makes no host boot, driver or cgroup changes.

The `rust-bundles` image supplies immutable downloaded bundles and the Java runtime,
not the Rust toolchains. Its default doctor invocation does not advertise those
backends as ready, because the image does not configure their executable paths.

### Retaining unavailable release archives

The canonical Prusti 2024 release was removed upstream. The lock now uses the
[immutable preserved release](https://github.com/sheelmorjaria/formalspecgen-judge-artifacts/releases/tag/prusti-2024-03-26-1504).
Its unchanged binary SHA-256 remains
`1f504aa6b26169e8438c9e98624f800c20a6193a997df19768b28d8173b35057`.
All 11 published asset digests were checked before publication. The release
includes exact Prusti/Viper source archives, locked Rust dependency sources and
original license notices. Empty-cache installation and subsequent offline
reverification succeeded. This establishes availability and identity, not new
verifier qualification. Retain an independent offline archive as well.

Native installs can import it explicitly without bypassing the digest check:

```bash
python3 scripts/install_judges.py --profile rust-bundles \
  --prefix /operator/immutable-bundles --cache /operator/download-cache \
  --archive prusti=/operator/archives/prusti-release-ubuntu-2024-03-26-1504.zip
```

The Docker Rust target uses the same HTTPS mirror by default. An optional
`FSG_PRUSTI_ARCHIVE_URL` supplies an alternate HTTPS mirror through the
`PRUSTI_ARCHIVE_URL` build argument; the locked hash still applies.
For a retained local copy, it can instead read
the archive named by `PRUSTI_ARCHIVE_NAME` from the read-only named build context
`prusti-archives`; Compose supplies its directory from `FSG_PRUSTI_ARCHIVE_DIR`.
Use a dedicated directory containing that archive.
For raw Docker, use `--build-context prusti-archives=/absolute/path/to/operator-archives`.
Named contexts require a recent Compose/BuildKit installation. An empty default
directory selects HTTPS acquisition rather than a local import.
The archive is cached and its extracted judge bytes become part of the image.
The input archive is outside the main application context; it is not a secret.

An operator-hosted HTTPS mirror can instead be selected with
`--archive-url prusti=https://operator.example/archives/prusti.zip`. Both local
imports and mirrors must match the existing locked SHA-256; they cannot change
versions. `--offline` still prohibits downloading from a mirror. CI accepts the
repository variable `FSG_PRUSTI_ARCHIVE_URL` for alternate deployment mirrors.
That variable is configured to the preserved release in the public FormalSpecGen
repository. The old nightly URL is retained as provenance, not a download fallback.
Other judge distributions retain their own upstream URLs pending their individual
source/license preservation reviews. Mirror publication does not authorize an
upgrade; candidate versions require separate execution acceptance.

Next packages are a protected native-wheel installation, explicit host provisioning
and acceptance, Rust runtime provisioning, additional judge profiles, and environment identity binding in
verification receipts. Package inventories and installer receipts alone do not
authorize evidence reuse or authenticate a deployment.
