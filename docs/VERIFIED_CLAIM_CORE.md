# Qualified native claim-core profile

This optional operator profile cross-checks normalized claim decisions using the
installed `fsg-verified-claims` Rust extension. Existing Python installations and
strict MCP isolation profiles remain compatible. Isolation alone does not imply
that the native claim-core profile is enabled.

## Qualification and operator adoption

The operator independently verifies the trusted CI run, archive digest, listed
artifact digests, and qualification replay in `formalspecgen-verified-core`.
Adoption is an explicit operator action; a JSON `ci_qualified` field does not
establish CI authenticity. FormalSpecGen does not query GitHub during verification.

Install the accepted native wheel in the trusted FormalSpecGen environment,
outside the agent workspace. Use a restrictive installation umask and ensure its
files are not group/world writable. Materialize the deployment identity using
`scripts/materialize_claim_core_deployment.py` with the accepted qualification
JSON, wheel, and both independently accepted SHA-256 values. The script publishes
a new mode-0600 file and refuses replacement. Its output binds every relevant
wheel payload, the core revision, and the qualification identity. Wheel RECORD
is excluded because installers rewrite it; it is not an execution input.

Configure the trusted CLI/MCP launcher with:

```
FORMALSPECGEN_REQUIRE_QUALIFIED_CLAIM_CORE=1
FORMALSPECGEN_CLAIM_CORE_QUALIFICATION=/protected/claim-core-deployment.json
```

The receipt must be outside the workspace, a bounded regular file, and owned by
the operator or root without group/world write permission. The installed payload
must match the accepted wheel, including the native extension and Python wrapper.
The loaded module identities must belong to that checked payload. Missing,
modified, incompatible, or disagreeing native code fails closed with `NO_PROOF`.
No fallback is permitted in this profile. The older
`FORMALSPECGEN_REQUIRE_VERIFIED_CLAIM_CORE=1` option requires an extension but does
not establish qualified wheel provenance; it is not a substitute for this profile.

These checks assume an operator-controlled Python installation and launcher.
Run installed code independently of the project (for example with Python `-I`).
The checks are not an operating-system security boundary against an agent running
with the same authority as the operator, nor an authentication mechanism for the
operator. Protect parent directories, launcher configuration and installed code
with the deployment's existing privilege separation. Do not give an agent the
ability to choose the deployment receipt or alter those files.

## Decisions and receipts

Every claim decision reports `claim_core`, including `execution_mode`,
`core_revision`, `wheel_sha256`, qualification/deployment digests, and whether
qualification was required. Qualified success uses
`QUALIFIED_NATIVE_CROSSCHECKED`. Other modes distinguish Python reference,
unqualified native cross-checking, and rejection. No core revision or wheel
digest is invented for a Python-only installation.

MCP verification receipts include this metadata in both the proof artifact and
terminal manifest. In the qualified profile CLI `verify` also publishes a
write-once receipt under `.formalspecgen/cli-evidence`; publication failure
invalidates the response. Legacy CLI behavior is preserved outside this profile.

## Assurance boundary

The Lean correspondence theorem concerns the normalized Rust decision function.
Python normalization, the ABI, receipt materialization, import machinery, and OS
are outside that theorem. Receipts explicitly report
`normalization_verified=false`. Native agreement does not authenticate verifier
observations, prove specification adequacy, or raise the underlying verifier's
claim. The existing raw observation behavior is preserved: a literal false
`obligations_complete` differs from malformed string/numeric values or absence.
A change to that policy requires separate specification and qualification.

## Installed transport qualification

Build and install the proposed FormalSpecGen wheel independently of the project,
then run `scripts/check_claim_core_transport.py` with `--python` pointing at that
installation, `--qualification` pointing at the operator deployment receipt,
`--workspace` pointing at a new disposable directory, and `--output` pointing at
a new report path. CI qualification must pass `--require-success` in a provisioned
OpenJML/Bubblewrap/cgroup environment. The script uses real MCP stdio and CLI
subprocesses with Python `-I`, checks parse and ESC decisions, and independently
checks both manifest and proof-artifact digests and provenance. Negative-only
runs are useful deployment diagnostics but explicitly do not satisfy positive
verifier acceptance. This qualification does not change whole-command parity.

The deployment boundary follows the workflow's captured `workspace_root`, not
merely the process launch directory. Context-carrying verification services pass
that root through normalization into native qualification, including when CLI
verification is launched outside the source directory. Provenance records the
root used for that check. Direct policy callers without a workflow context
retain their current-directory default; they must supply `workspace_root` when
their source boundary differs.

Transport qualification rejects receipts whose hashes are internally correct but
whose terminal/proof decisions, request, source snapshot, execution observation,
or native provenance contradict the returned result and independent fixture.
Successful parse must claim `NO_PROOF`; successful ESC must claim
`DEDUCTIVE_PROOF` and retain enforced execution. These gates use explicit runtime
checks, so running Python with optimization cannot disable them. The optional
`--expected-core-revision` pins the adopted core revision for an acceptance run.
