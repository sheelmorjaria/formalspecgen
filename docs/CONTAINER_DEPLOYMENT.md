# Reproducible dependency environments

This first infrastructure package supports **Linux x86_64 base, Java and TLC
dependency/discovery environments**. It does not qualify container execution or
replace the native strict executor. Rust, C/C++, security, foundational and
core-proof images remain future packages; no `full` profile is advertised.

## Shared installer

The version-controlled `environments/judges.lock.json` is the source for OpenJML
21.0.27 and the TLA+ 1.7.4 distribution's download URLs, SHA-256 hashes and size limits.
The latter includes TLC, whose own help banner reports version 2.19. Native Ubuntu,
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

## Container build and discovery

```bash
docker compose build java
docker compose run --rm java formalspecgen doctor
docker compose run --rm architecture java -cp /opt/formalspecgen/judges/tla2tools.jar tlc2.TLC -help
docker compose run --rm java python -I -u -m mcp_server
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

Next packages are a protected native-wheel installation, explicit host provisioning
and acceptance, additional judge profiles, and environment identity binding in
verification receipts. Package inventories and installer receipts alone do not
authorize evidence reuse or authenticate a deployment.
