# Connected candidate modelling

The third package connects Requirements Studio and finite decision tables to the existing Design Studio. `engineering tests|traceability|report` and `engineering_workflow` share a typed service. Required input is a candidate catalogue. Optional rules, database and sequential V2 inputs are captured under a single two-megabyte, four-file budget.

## Use-case views

`diagram generate requirements.json --view usecase` renders declared actors and use cases. `--view activity --use-case UC-RESERVE` shows ordered actions, anchored alternatives and outcomes. `--view sequence --use-case UC-RESERVE` shows a main scenario and independent alternative scenario groups; alternatives replay their main prefix through the anchor and then follow their declared steps. These groups are examples, not a cumulative execution or proof of guard semantics.

Stable element identifiers and exact captured JSON pointers support source navigation. Class/ER views continue to derive from relational input, while state views derive from the supported sequential V2 subset. Diagrams do not infer cross-model equivalence. All six views use the same closed serializer, immutable publication and optional strict renderer. Activity SVG from PlantUML omits node aliases; its labels are checked and the workbench's element selector supplies navigation. Other views retain alias checking and click navigation. Browser rendering is a preview, distinct from isolated server rendering.

## Test specifications

Each main and alternative use-case flow yields a deterministic JSON test specification. Alternative preconditions include the branch condition; expected outcomes and preserved fields remain declarations. Rule-derived tests add finite input representatives, with unresolved or ambiguous oracles retained explicitly. No tests are compiled or executed, and no new executable test backend is claimed.

## Traceability

Nodes record input byte identities and JSON pointers. Edges distinguish DECLARED associations from DETERMINISTIC_DERIVATION. Optional catalogue model links can target captured database columns (`table.column`), V2 invariant IDs or operation names. Absent models or targets produce unresolved entries. A linked rule table must bind the exact catalogue byte digest. Caller review metadata never grants authenticated review status.

Reports include model test specifications, traceability, use-case/activity/sequence views and, when supplied, class/ER/state views. Optional publication retains original inputs, canonical JSON, generated PlantUML and escaped Markdown. The service never invokes a provider, renderer, database or verifier. Verification evidence remains NOT_SUPPLIED, tests remain NOT_EXECUTED, and claims remain NO_PROOF.

## Worked inventory path

1. Save the catalogue from `requirements example` as `requirements.json` (either raw catalogue or full result envelope).
2. Run `requirements lint requirements.json` and review candidate assumptions.
3. Save the table from `rules example --catalogue requirements.json` as `rules.json`.
4. Run `rules check rules.json --catalogue requirements.json`.
5. Run `engineering report requirements.json --rules rules.json --publish --json -`.
6. Inspect the retained tests, declared links, views and claim limits. Use separate admitted verification workflows for execution evidence; this report does not establish verification applicability or sufficiency.

Admission and local validation do not mark these workflows CI-qualified complete. Exact-revision transport and provisioned rendering evidence remain separate gates.

## Retained consumer evidence

Report mode can now accept a digest-bound consumer manifest through
`--consumer-evidence` and `--expected-consumer-evidence-sha256`, with explicit
`--rules`. This separately replays retained finite evidence without executing
tests in the report. Model plans remain unexecuted; disagreements, incomplete
runs, source bindings and claim limits remain explicit. See
[Engineering evidence reports](ENGINEERING_EVIDENCE_REPORTS.md).
