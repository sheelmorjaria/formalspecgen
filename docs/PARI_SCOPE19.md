# Pari Scope19 finite projection adapter

This profile checks whether a declared finite decision can be expressed using a selected projection. It does not interpret natural language, execute Board actions, replace FormalSpecGen's IRs or establish implementation correctness. All results retain `NO_PROOF` and `invocation_authorized: false`.

## Interfaces

```bash
formalspecgen reason example --json -
formalspecgen reason validate projection.json --json -
formalspecgen reason project projection.json --publish --json -
formalspecgen reason replay returned/pari-audit.json --publish --json -
```

MCP uses `analyse_projection(operation, source=None, publish=False, expected_input_sha256=None)`. Operation is one of example, validate, prepare, project or replay. The profile is fixed to `pari-scope19-projection-v1`; callers cannot select JavaScript, module paths, export names, executables or resource policies.

Example and validate perform no external execution. Source is required except for example. Prepare, project and replay require explicit immutable publication. Optional `--expected-input-sha256` binds the exact captured input/audit bytes, including whitespace; example rejects this option. Existing models and audits are never edited. Publication writes only new artifacts under the designated output root.

## Input schema and scope

The input document uses `schema_version: formalspecgen-pari-scope19-input-v1` and exactly question, operators, worlds, allowed and weights:

```json
{
  "schema_version": "formalspecgen-pari-scope19-input-v1",
  "question": "Does Hold matter?",
  "operators": ["Approved", "Enough", "Hold"],
  "allowed": ["Approved", "Enough"],
  "worlds": [
    {"id": "Ready", "bits": "110", "target": 1},
    {"id": "Held", "bits": "111", "target": 0}
  ],
  "weights": null
}
```

Worlds contain the explicitly declared cases, not an implicit full cross-product. The example command supplies all eight Boolean combinations for the inventory decision. Limits are:

| Field/resource | Fixed limit |
| --- | --- |
| Predicates | 8 unique ASCII names, at most 32 characters |
| Cases | 256 unique IDs; bits follow declared predicate order |
| Target | Exact integer 0 or 1; Boolean, float and string coercion rejected |
| Allowed predicates | Distinct subset of declared names |
| Question | 300 UTF-16 code units; nonblank and no NUL |
| Weights | Explicit null or one positive integer ≤1,000,000 per case |
| Model input bytes | 128,000 |
| Raw replay/audit/output bytes | 1,000,000 |
| JSON complexity | Depth 16 and 32,768 visited values |
| Execution | 30 seconds, 512 MiB, 32 tasks, network denied |
| Writable work/tmp | 8 MiB each; Node permission model also denies filesystem writes |

No cases are silently truncated. An empty table is structurally valid but returns `NO_CASES` with `request_satisfied: false` and a null preservation result. A complete inexpressibility analysis satisfies the analysis request; it does not satisfy the property being investigated. Weighted results use only supplied weights; case counts do not imply probabilities.

## Operator-supplied assets

The engine is **not included in the wheel, source distribution or container**. Its code redistribution terms must be resolved separately before vendoring or mirroring it. Set these variables in a trusted service launcher outside the agent-editable workspace:

```bash
export FORMALSPECGEN_PARI_ENGINE=/opt/formalspecgen-pari/pari.js
export FORMALSPECGEN_PARI_NODE=/opt/formalspecgen-pari/node/bin/node
```

Supported identities for this initial Linux/x86-64 profile:

| Asset | Expected identity |
| --- | --- |
| Pari engine release | supplied 0.27 CommonJS engine |
| Engine SHA-256 | `524dd1d6ddbe10449ce96f7ef3f77232d68a5ea6da692a19aa0ab1f09d8244d2` |
| Node runtime | 24.21.0, inspected self-contained Linux binary |
| Node executable SHA-256 | `7fde7b8afa198da66257f42ee2001d874c7355631e6d1579a5fb5ef1f246df4c` |

The system Node 22 executable is not interchangeable with this pin. Version strings alone do not establish the required binary identity. Asset paths must be absolute regular files without a final symlink. Both assets are captured and hashed once, copied into a private source snapshot and used from those captured bytes. Read-only runtime execution permission changes no snapshot bytes. Application-generated dispatch code is captured with the model.

The strict executor controls environment, filesystem, network and cgroups; no `NODE_OPTIONS`, `NODE_PATH` or caller environment is forwarded. Only Scope19 is dispatched. No unrestricted fallback exists. Missing assets, wrong hashes, unavailable isolation and partial execution fail closed. Returned execution identities and policies must match the requested snapshot and fixed policy before results can be accepted.

## Independent checking and claims

The Python reference derives feature masks separating every positive/negative case pair and checks all at most 256 feature subsets. This differs from Pari's grouping algorithm. It reconstructs and type-checks the full expected audit, including witnesses, minimal vocabulary extensions, definitions, counts and exact weight fractions. JSON comparison distinguishes numbers, booleans and strings.

The summary reports EXPRESSIBLE, INEXPRESSIBLE or NO_CASES. EXPRESSIBLE establishes existence of a decision function over the projected declared cases. It does not establish that a generated implementation uses that function, that all real cases were supplied, or that target labels capture the requirement correctly. A full-vocabulary witness means the listed predicates still cannot distinguish the opposing labels. Definitions are summarized by operators, term count and expression digest; exact formulas remain in the raw audit artifact.

The reference checker and adapter have no Rust/Lean correspondence proof. The verified claim classifier and software judge profiles are unchanged. No inference result grants human approval or operational authority.

## Audits and publication

Project/replay retain original captured input, exact `pari-audit.json` output bytes, the actual data sent to the engine, a canonical summary, generator identities and the execution observation. Expected asset pins in the response are metadata; the retained execution snapshot records their actual captured identities. Engine and Node executable bytes are not published.

Pari's replay is sensitive to JSON key order. The canonical FormalSpecGen envelope must never replace the raw engine audit. Optional input-digest acceptance binds the selected audit bytes. Replay also verifies the independently checked input; a different valid inquiry cannot be substituted. Valid replay can normalize harmless JSON whitespace in its output, while retaining the original source bytes and their identity separately.

Duplicate JSON fields are rejected before engine execution. Canonical key sorting may preserve JSON meaning while making the engine's own replay fail; that is a rejected replay, not permission to reconstruct a replacement audit. Altered or malformed output is retained as `pari-output.txt` (the executor’s decoded diagnostic output) when available, with a failed request. Executed failures retain observations, and publication failure cannot return a satisfied request.

## Qualification

Ordinary CI covers schema, the complete 2,048 three-input Boolean-function/projection combinations against a separate receiving-function oracle, malformed/tampered results, permissions, publication, asset identity and installed CLI/MCP behavior without private assets.

Real-engine qualification is opt-in because the source is operator-supplied. With provisioned strict isolation and the pinned assets, run:

```bash
FORMALSPECGEN_REQUIRE_PARI_ACCEPTANCE=1 \
FORMALSPECGEN_PARI_ACCEPTANCE_DIR=/outside/checkout/pari-evidence \
python -m pytest --no-cov -q tests/test_pari_scope_acceptance.py
```

Real qualification requires an installed environment. Set `FORMALSPECGEN_PARI_ACCEPTANCE_PYTHON` and `FORMALSPECGEN_PARI_ACCEPTANCE_SERVER` to the installed interpreter and module. The test uses isolated Python startup and adversarial workspace import names, compares real CLI/MCP results, captures immutable artifacts, checks every retained digest and records commit/tree/clean-worktree identities. It covers lost/restored information, weights, empty scope, raw replay, key-order rejection, duplicate JSON and stale source identities.

**A skipped real-engine test is not acceptance evidence.** Hosted CI without separately provisioned assets cannot qualify the real-engine profile. Report local provisioned validation separately from trusted exact-revision CI qualification; the checked-in parity baseline remains evidence-free and whole-command completion is not asserted by admission alone.

## Revision-bound replay and private CI

`scripts.qualify_pari_scope` consumes the sanitized acceptance-v2 bundle from
`tests/test_pari_scope_acceptance.py`. It requires a clean committed revision,
all eighteen declared CLI/MCP cases, the observed tool schema and invocation
arguments, installed transport paths, and captured fixture bytes. The evaluator
checks the independent finite reference, exact execution policy and snapshot,
raw audit identity, published payload, receipt, ledger chain and terminal result.
It reads only bounded relative bundle copies, never the original runner paths.

```bash
python -m scripts.qualify_pari_scope \
  --evidence /operator/pari-acceptance \
  --output /operator/pari-replay.json
```

`REPLAY_MATCHED` means the supplied observations are internally consistent with
the tested implementation. It does not authenticate their origin or grant an
approval. Trusted CI run identity and its exact commit must be checked separately.
The checked-in replay fixture is regression test data, not qualification evidence.
Whole-command completion is not changed by this scoped replay report.

The existing tests workflow includes an independent, manual-only
`Private Pari Scope19 qualification` job. Ordinary pull-request runs skip it;
a skipped test or job never establishes real-engine acceptance. The job requires:

- Repository variable `FSG_PARI_CI_ENABLED=1`.
- Environment `pari-qualification`, restricted to the explicitly trusted branch
  and `main`, without pull-request merge-ref or wildcard access.
- Environment variable `FSG_PARI_QUALIFICATION_SHA` containing the exact selected
  commit. A mismatch fails before asset restoration.
- Seventeen environment secrets `FSG_PARI_PART_01` through `FSG_PARI_PART_17` holding
  ordered chunks of the base64-encoded, gzip-compressed operator engine, at most
  32,000 characters per part. These are private asset transport, not repository
  contents or downloadable qualification artifacts.

The restoration helper limits decompression, requires the fixed engine digest,
and creates a new private runner directory. The `pari_only=true` manual input runs this job without duplicating ordinary CI.
The job installs the pinned runtime,
builds an installed wheel outside the checkout, runs mandatory strict CLI/MCP
acceptance, replays the bundle, removes the private engine and retains only
sanitized observations for ninety days. No engine or runtime bytes enter the
artifact upload or cache. This CI channel does not confer redistribution rights.

## Preparing an inquiry from decision tables

`reason prepare spec.json --publish --json -` and the corresponding MCP
`prepare` operation capture a versioned, digest-bound decision-table projection
specification. They use a separate non-executing profile and return a published
projection plus a digest-bound `project` continuation. No engine or provider is
called during preparation. See [the bridge contract and worked example](RULES_PROJECTION.md).

## Preserving all declared actions

For complete symbolic outcome and obligation sets, use the separate native
[`reason check-actions` profile](COMPLETE_ACTION_PROJECTION.md). It does not
execute Pari and does not establish actual implementation effects. Binary
Scope19 analysis retains its original scope and qualification requirements.
