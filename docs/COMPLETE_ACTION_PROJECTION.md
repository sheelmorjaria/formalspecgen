# Complete symbolic action projection

`reason check-actions` checks whether the selected predicates preserve **every
outcome and obligation identifier** in a captured finite decision table. This is
the native `complete-action-projection-v1` profile. It runs no Pari engine,
provider, compiler or implementation. The binary Scope19 profile remains a
separate, permissioned integration; see [Scope19](PARI_SCOPE19.md) and the
[binary bridge](RULES_PROJECTION.md).

## Run the worked example

From a trusted installation, copy `examples/complete-actions/` into a disposable
workspace and run from that directory:

```bash
formalspecgen reason check-actions spec.json --publish --json -
```

MCP uses the same request through `analyse_projection`:

```json
{"operation":"check-actions","source":"spec.json","publish":true}
```

Optionally bind the specification's exact bytes with
`--expected-input-sha256` or MCP `expected_input_sha256`. Table and catalogue
byte digests are mandatory within the specification. Editing either source
requires deliberately accepting its new digest. Published bundles are immutable.
Read, new-output and evidence-publication permissions are required; external
execution permission is neither requested nor used.

## Specification and complete outputs

The specification is `formalspecgen-rules-action-projection-v1`. It contains a
question, digest-bound `table` and optional `catalogue`, named typed comparison
`predicates`, and the `allowed` predicate names. Unlike the binary bridge, it has
no selected `outcome` field. Unrecognized fields and unsupported schemas fail.
The checked example contains the complete schema and valid byte digests.

For each admissible input, exactly one rule must match. Zero matching rules or
multiple matching rules fail, even when the overlapping rules declare identical
actions. Each rule must declare exactly one outcome and may also declare
obligations. Action sets are compared canonically, preserving distinct outcome
and obligation identities. Labels are not executable semantics: this check does
not establish execution order, state changes, or performance of an obligation.

The example has three input cases:

| Reason | Outcome | Obligation |
|---|---|---|
| 0 | refuse | notify |
| 1 | reserve | none |
| 2 | refuse | review |

The selected predicate `CanReserve` distinguishes reserve from refusal but loses
the distinction between the two refusal obligations. The returned witness links
those cases to their source rules and requirements. Adding `StockRefusal` to
`allowed` restores preservation across these declared cases. The checker also
reports inclusion-minimal predicate extensions and bases. If even all declared
predicates lose a distinction, `full_vocabulary_counterexample` identifies it.

## Results and evidence

A completed analysis has status `ACTION_PROJECTION_ANALYSED` and
`request_satisfied: true`, whether its finding is `PRESERVED` or
`INFORMATION_LOSS`. Satisfaction means that the analysis completed, not that the
projection preserved the outputs. Inspect `result.analysis.preserving` and the
finding. An empty admissible domain returns `NO_CASES`, an unsatisfied request,
and null preservation/unreachability; it establishes no vacuous success.

Every result remains `NO_PROOF`, with `pari_executed`, `actual_effects_checked`,
`tests_executed`, `review_authenticated`, `source_refinement_proved` and
`invocation_authorized` false. Captured requirements remain candidates with
declared links. No result authenticates their author, review, or adequacy.

The bundle contains the captured specification, original table/catalogue bytes,
`action-projection.json`, `action-audit.json`, generated result, generation
receipt and evidence ledger. The audit records output classes, input groups,
opposing cases, minimal predicate sets, unreachable action identifiers and, when
preserved, a lookup table over the observed signatures. Unseen signatures gain
no default decision.

Counterexamples include input values, rule and action identifiers, requirement
text and source spans. Spans use Unicode code points and bind the source document
text digest. Without a catalogue, the witness still identifies rules and inputs;
it invents no requirement source. These references establish provenance of the
captured declarations, not semantic equivalence to their prose.

## Bounds and failure behavior

The complete Cartesian input grid must fit within **256 cases before filtering**.
There are at most eight predicates and 32 declared actions. The specification
is limited to 128,000 bytes. Sources share a 2 MB capture budget, with constrained JSON structure and no-follow file capture.
The existing 1 MB audit budget also applies. Oversized audits return
`RESOURCE_LIMIT`; outputs are never silently truncated into an accepted result.
Missing publication permission, stale digests, unsafe paths, malformed input,
unsupported fields, overlapping rules and uncovered cases fail closed.

The primary grouping algorithm is independently checked by an opposing-pair
reference algorithm. This is finite consistency evidence, not a Lean proof or
proof of the checker implementation. Production consumer execution and
requirements reconciliation remain separate backlog packages.

## Qualification

`tests/test_complete_actions.py` includes exhaustive small multi-outcome tables
and the binary-success/full-obligation-loss regression.
`tests/test_complete_action_transport.py` requires a separately installed wheel
and records actual CLI/MCP calls for ten positive and negative configurations.
Set `FORMALSPECGEN_REQUIRE_ACTION_ACCEPTANCE=1` in a provisioned acceptance job;
a skipped test is not qualification.

`scripts/qualify_complete_actions.py` checks a clean committed revision, exact
captured fixtures, tool arguments, CLI envelopes, artifact digests, publication
receipts, independently reconstructed cases, source-linked witnesses and the
finite reference result. Its replay establishes internal consistency, not the
origin of a bundle. CI provenance must be checked separately. Whole-command
completion remains dependent on the full declared `reason` workflow contract.

## Execute the receiving consumer

The separate [finite consumer workflow](FINITE_CONSUMER.md) generates a receiver
and compares its actual returned identifiers against an independent table oracle
in strict isolation. It preserves this profile's finite/proof/authority limits.
