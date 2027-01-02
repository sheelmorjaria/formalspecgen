# Decision tables to finite projection inquiries

`reason prepare` captures a candidate decision table and prepares one explicitly
selected binary decision for Pari Scope19. Preparation performs no provider call,
Pari execution, software verification, approval or operational action. Every
result retains `NO_PROOF` and the source table remains `CANDIDATE`.

## Worked example

Use an installation containing this profile, with the working directory set to
`examples/rules-projection`. The example files are declarations, not reviewed
requirements or verified business logic.

```bash
formalspecgen reason prepare spec.json --publish --json -
```

MCP uses `analyse_projection(operation="prepare", source="spec.json", publish=True)`.
This selects the non-executing `decision-table-projection-v1` profile. It requires
workspace reading and immutable publication, but grants no external execution.

The response includes `next_request`, an exact MCP request for the separately
permissioned `project` operation. Its source is the published `projection.json`
artifact, and `expected_input_sha256` binds its exact bytes. Running that request
requires the qualified Pari assets and strict execution boundary described in
[the Scope19 guide](PARI_SCOPE19.md). Preparation never executes the continuation.

The example defines reservation as the selected outcome. It declares three
predicates: authentication, positive quantity and sufficient stock. Hiding the
stock predicate makes reservation inexpressible from the remaining information.
A new specification including `Enough` in `allowed` restores expressibility over
these forty declared cases. Produce a new bundle; do not edit existing artifacts.

## Versioned specification

The closed input schema is `formalspecgen-rules-projection-v1`:

```json
{
  "schema_version": "formalspecgen-rules-projection-v1",
  "question": "May stock be reserved?",
  "table": {"path": "table.json", "sha256": "<exact raw-file SHA-256>"},
  "outcome": "ACTION-reserve",
  "predicates": [
    {"name": "Authenticated", "condition": {"field": "authenticated", "operator": "eq", "value": true}},
    {"name": "Positive", "condition": {"field": "quantity", "operator": "gt", "value": 0}},
    {"name": "Enough", "condition": {"field": "quantity", "operator": "le", "other_field": "stock"}}
  ],
  "allowed": ["Authenticated", "Positive"]
}
```

The placeholder digest above is explanatory; the checked-in example contains
its actual digest. Relative file paths resolve against the authorized workspace root,
not the specification file's directory. Absolute paths must also remain inside that root. Inputs must be bounded regular files
under that root. Symlinks and workspace escapes are rejected.

`catalogue` optionally supplies another `{path, sha256}` binding. A table linked
to requirements must supply the exact captured catalogue expected by its own
`catalogue_sha256`; unknown requirement references are rejected. These digest
bindings connect declarations, without authenticating their authors or review.
The optional CLI `--expected-input-sha256` additionally binds the specification's
raw bytes. Table and catalogue digests are mandatory whenever those sources exist.

## Translation contract

- At most eight named predicates use the existing rule comparison language.
  Their names must be unique and their operands must match declared variable
  types. `allowed` is a distinct subset. A zero-predicate inquiry is permitted.
- The entire declared Cartesian grid must contain at most 256 cases **before**
  admissibility filtering. Oversized grids fail; there is no sampling fallback.
- Existing admissibility predicates filter that bounded grid. An empty admissible
  domain is rejected. Original grid positions give stable world identifiers.
- Every admissible input must match exactly one rule. Gaps and multiple matches
  are rejected, including multiple rows declaring identical actions. No priority
  order, default outcome or conflict resolution is invented.
- The selected action must be a declared outcome, not an obligation. Each target
  is 1 exactly when the uniquely matched row selects that outcome, otherwise 0.
- Other outcomes are deliberately collapsed into 0; obligations are retained in
  the source-case mapping but are not encoded as target decisions. This is not a
  claim that the projection preserves the entire decision table.
- Every generated world retains its source inputs, rule, declared actions and
  requirement links. No probabilities or test execution are inferred.

The aggregate captured-input budget is at most two million bytes, further
restricted by the workflow context. The specification itself uses the existing
128,000-byte projection input limit and JSON complexity limits. Enumeration is
bounded by the table schema and the 256-case grid; no external code is evaluated.

## Publication and qualification

A new immutable bundle retains the original specification, original table,
optional catalogue, generated projection, source-case mapping, implementation
identities and canonical receipts. Failed publication cannot return a usable
continuation. The next stage captures the projection bytes again and checks the
accepted digest before running the isolated engine.

Unit and installed-wheel tests cover preparation independently of Pari. Real
qualification adds CLI/MCP preparation-to-engine handoffs for the lost and
restored stock predicate. `scripts.qualify_rules_projection` independently checks
the pinned inventory truth table, source identities, publication ledger and
execution handoff, then replays the supplied observations. Its `REPLAY_MATCHED`
result does not authenticate origin; trusted CI provenance is checked separately.
A skipped private-engine test never qualifies this bridge, and no new whole-command
completion is inferred from these scoped profiles.

## Preserving all declared actions

For complete symbolic outcome and obligation sets, use the separate native
[`reason check-actions` profile](COMPLETE_ACTION_PROJECTION.md). It does not
execute Pari and does not establish actual implementation effects. Binary
Scope19 analysis retains its original scope and qualification requirements.
