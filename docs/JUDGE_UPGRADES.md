# Judge upgrade qualification candidate

This branch proposes the compatible upgrades below. Prusti 0.3.0 remains an
explicit experiment because a legacy strategy contract regresses. The tools are installed in a separate
operator test prefix and have local execution acceptance, but remain **pending
exact-revision CI qualification**. No production service, host driver or default
host Rustup configuration is changed.

| Judge | Previous pin | Proposed pin |
| --- | --- | --- |
| Prusti default | 2024-03-26-1504 / 0.2.2 | unchanged |
| Prusti experiment | 2024-03-26-1504 / 0.2.2 | 2026-11-27-1309 / 0.3.0; blocked |
| Prusti default Rust | nightly-2023-09-15 | unchanged |
| Experimental Prusti Rust | nightly-2023-09-15 | nightly-2026-08-15 |
| Kani | 0.67.0 | 0.69.0 |
| Kani Rust | nightly-2025-11-21 | beta-2026-12-22 |
| OpenJML | 21.0.27 | 21.0.30 |
| TLA+ distribution | 1.7.4 | 1.8.0 |
| Frama-C | 33.0-Arsenic | 34.0-Selenium |
| ESBMC standalone bundle | 8.5 | 9.0.2 |
| Semgrep | 1.138.0 | 1.190.0 |

`environments/judges.lock.json` records the compatible proposed archive identities,
retaining old Prusti. `environments/judges.prusti-0.3.lock.json` explicitly selects
the new Prusti experiment; it is not the default or a fallback.
`environments/judges.baseline.lock.json` retains the six prior archive pins and
their profiles. Install them into **separate prefixes**:

```bash
python3 scripts/install_judges.py --profile java --profile architecture \
  --profile rust-bundles --profile c-cpp \
  --prefix /operator/judges/upgrade --cache /operator/download-cache

python3 scripts/install_judges.py --lock environments/judges.baseline.lock.json \
  --profile java --profile architecture --profile rust-bundles --profile c-cpp \
  --prefix /operator/judges/baseline --cache /operator/download-cache
```

Rust runtime provisioning remains explicit: use the locked Prusti nightly with
`rustc-dev`, `llvm-tools-preview` and `rust-std`, and read Kani's exact compiler
identity from its captured `rust-toolchain-version`. Keep the pristine Kani
installation intact; create a runtime copy before adding its `toolchain` link.
Match `RUSTC_BIN` and mounted `RUSTUP_HOME` when selecting Rust parse/check tools.

Semgrep is isolated from the application in its own Python 3.12 environment.
`environments/security.in` selects Semgrep and Pydantic; `security.lock` hashes the
entire resolved dependency graph. CI and the `security` container target install
with `--require-hashes --only-binary=:all:`. On native systems, the interpreter
and standard library must be reachable inside the existing trusted tool/system
mounts. A user-managed interpreter outside them is not permission to widen mounts.
The previous Semgrep package pin remains in the parent infrastructure revision;
the baseline archive lock does not claim to reproduce its formerly floating
Python transitive dependencies.

## Availability and source preservation

Both Prusti distributions have separate immutable preserved releases:

- [Qualified-version baseline](https://github.com/sheelmorjaria/formalspecgen-judge-artifacts/releases/tag/prusti-2024-03-26-1504)
- [New upstream nightly candidate](https://github.com/sheelmorjaria/formalspecgen-judge-artifacts/releases/tag/prusti-2026-11-27-1309)

Their binary archives are unchanged. Exact Prusti/PCG/Viper sources, locked Rust
dependency sources, notices and checksums accompany them. Asset identities were
checked before publication; preservation is not verifier qualification. Other
archive judges retain official stable release URLs; their new GitHub asset
digests are recorded where published. Frama-C's hash was computed from its
official HTTPS download because no published binary checksum sidecar was found.
No upstream signature verification is claimed for that download.

Default CI continues using `FSG_PRUSTI_ARCHIVE_URL` with the preserved 2024 Prusti
mirror. The separate experimental lock uses the new immutable mirror explicitly.
Neither selection automatically retries with another verifier version. ESBMC now comes from the
locked standalone bundle in CI rather than an unpinned PPA. The source/configuration
change must be qualified before merging.

## Local acceptance scope

The local acceptance checks include:

- The existing 24 real MCP verification variants, including supported modes,
  exports, explicit rejections and negative proofs across five proof backends.
- Ten positive/negative cases compared through installed CLI and MCP: twenty
  actual executions with enforced isolation, qualified-native claim decisions
  from core revision `6ca2181`, and integrity-checked published receipts.
- TLC valid/counterexample fixtures, domain-validation transport and existing
  Frama-C HAL/heap checks.
- Ten Semgrep fixtures with captured local rules/default rules and network-denied
  execution; no registry/provider fallback.
- Cold mirror installation, offline cache reverification and positive/negative
  execution of the retained old Prusti.

Prusti 0.3.0 exposed host-CPU-dependent JVM thread counts during CLI acceptance.
The adapter now captures a generated `Prusti.toml` specifying
`extra_jvm_args = ["-XX:ActiveProcessorCount=2"]`, copies it to the disposable
working directory and executes Prusti with positional shell arguments. The
configuration is part of the immutable execution input snapshot. Caller JVM
options are not inherited. The environment allowlist, 128-task process bound and
2 GiB memory bound are unchanged. A regression checks these invariants and that
failed verification remains `NO_PROOF`.

These tests do not establish source/model refinement, specification adequacy,
unbounded correctness or qualification of nested Docker sandbox execution. The
verified native decision core is unchanged; observation normalization remains
outside its proof scope.

## Blocked Prusti migration

The complete suite found that `test_real_prusti_proves_the_strategy_refactor`
fails with Prusti 0.3.0. The generated trait contract triggers `cannot encode
postcondition: dereference of the mutable reference &mut Meter in pure code`,
followed by verification errors. The result stays `NO_PROOF`. The test and
contract are retained unchanged; no trusted annotation, weaker postcondition,
proof skip or silent fallback is introduced. Consequently, 0.3.0 is preserved
and reproducibly selectable for further work but is not promoted as the default.
The old baseline remains available from the mirror and its original toolchain.

## Deferred decisions

The latest Z3 Linux release requires glibc 2.43 and does not fit the Ubuntu 24.04
base. A compatible Z3 5.4.1 archive was staged for separate solver/Why3 output
compatibility evaluation, but is not promoted here; the platform solver remains
fixed by the existing Ubuntu snapshot. Bundled solvers change only with their
explicit judge distributions. Missing TLAPS, Dafny, Rocq and other specialist
profiles are not advertised as installed or qualified by this upgrade.

Complete exact-commit CI and retain its artifacts before merging or deploying.
Keep baseline artifacts available for comparison and rollback; never replace an
immutable release or relabel local acceptance as trusted CI completion.

## Preserved TLC download identity

On 2026-12-31 upstream replaced `v1.8.0/tla2tools.jar` with different
bytes at the same URL. The installer correctly rejected the replacement.
The default and experimental-Prusti locks now use an immutable mirror of
the previously qualified jar, keeping SHA-256
`660e7b331afbf57249801377f8352d12d953c838bf94e1dedd6b4c42bc6766c8`
unchanged. Its embedded source revision is
`52a6ba2d8259ab43c365cc525d4f36e4da2986c9`; the mirror includes that
source archive and original license notices. The upstream release label
`1.8.0` alone does not identify the executable bytes. This is an acquisition
repair, not qualification of the replacement jar.
