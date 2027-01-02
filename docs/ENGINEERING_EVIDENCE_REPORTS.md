# Engineering reports with retained consumer evidence

`engineering report` can include a retained, digest-bound finite-consumer run.
It replays evidence and records its limits; it does not rerun the consumer,
contact CI, authenticate the producer, or approve requirements.

The [consumer workflow](FINITE_CONSUMER.md) supplies the original manifest path
and digest through `publication.receipt`. Use those exact values:

```text
formalspecgen engineering report catalogue.json --rules table.json
  --consumer-evidence <returned manifest path>
  --expected-consumer-evidence-sha256 <returned manifest digest>
  --publish --json -
```

MCP uses `engineering_workflow(operation="report", source="catalogue.json",
rules="table.json", consumer_evidence=..., expected_consumer_evidence_sha256=...,
publish=True)`. The evidence and digest fields must appear together. Evidence
requires report mode and explicit rules. Publication is optional; the read-only
report also works without a runtime installed. The new admitted profile is
`engineering-consumer-evidence-v1`, with read and optional new-output/publication
effects, and no external execution or provider permission.

## What is checked

The importer captures the selected `manifest.json` and its fixed v1 siblings
through a pinned directory descriptor, never following symbolic links. It checks:

- The accepted manifest bytes and RunLedger inventory, digests and hash chain.
- The generation receipt, request, semantic bindings and recorded observations.
- Exact captured requirements and rules against the report's current inputs.
- The captured specification, finite model, independently checked projection
  audit, independent table oracle, input cases and consumer identity.
- Snapshot/runtime/driver/policy identities for completed comparisons.
- Raw output, complete case coverage, every expected/observed identifier set,
  the final verdict and exact requirement spans on the first mismatch.

No path stored in a receipt or execution record grants permission to read that
path. Only fixed sibling names are opened. The original catalogue, table,
consumer and their supporting bytes are republished under `retained-consumer/`
when the report is published, together with the captured file inventory.

Only published `finite-consumer-node-v1` test runs and the supported driver,
runtime and receipt formats are interpreted. Unsupported schemas and unexplained
or inconsistent states are rejected, with no compatibility fallback.

## Preserve the distinctions

| Question | Report behavior |
|---|---|
| Is the bundle internally consistent? | Replays integrity and finite recorded findings |
| Does it use these report requirements and rules? | Requires exact byte identity, including whitespace |
| Is its producer authenticated? | `NOT_ASSESSED` |
| Does it apply to the current implementation, toolchain and policy? | Full applicability is not established |
| Can verification evidence be reused automatically? | Not authorized |
| Did this report execute tests? | Always false |
| Did the retained run finish its finite comparisons? | A separate retained flag and verdict |
| Were external business effects or source refinement proved? | No |

The input comparison uses the shared applicability service only for the two
captured model identities. It does not inherit global reuse authority. Recorded
producer implementation hashes remain recorded identities; they are not silently
replaced with the reporting installation's hashes or labelled qualified.

Every report remains `NO_PROOF` and the catalogue remains `CANDIDATE`. Successful
report generation (`request_satisfied: true`) can summarize a failed consumer run.
Read `retained_consumer.recorded_status` and `outputs_match` for that run's result.
The original model test plans remain unexecuted specifications.

## Disagreements, incomplete runs and traceability

The report retains `CONSUMER_MISMATCH`, including all compared cases, missing and
unexpected identifiers, and the first source-linked rule/requirement span.
Timeouts, unavailable runtimes, invalid outputs, empty domains and lost
projections remain explicit incomplete or non-executed findings, without an
invented passing comparison. An invalid or stale bundle blocks the requested
report instead of silently dropping the evidence.

Traceability adds distinct retained-run and observed-case nodes. Links are labelled
`CAPTURED_RETAINED_OBSERVATION`, `REPLAYED_SOURCE_TABLE_MAPPING` and
`DECLARED_RULE_REQUIREMENT_ASSOCIATION`. These labels do not establish that prose
requirements are adequate. Requirements with no retained compared cases remain
listed separately from ordinary declared model links.

Markdown and JSON distinguish model analysis, recorded execution status, exit
code, limits, comparisons, declared assumptions and unresolved assurance questions.
Untrusted text is escaped. Producer authenticity, external effects, other input
histories, current-context applicability and requirements review remain unresolved.

## Bounds and qualification

Ordinary report model inputs retain the two-megabyte/four-file capture budget.
Retained evidence has a separate **16 MB / 16-file** ceiling and bounded JSON
complexity. A published evidence report is capped at **24 MB**; context budgets
may lower these limits. The existing 2,048-node/8,192-edge graph limits and result
limits remain. Oversized inputs or publication fail explicitly; evidence and case
lists are never truncated into an accepted report.

`tests/test_engineering_report_transport.py` records actual installed CLI/MCP
calls while clearing runtime configuration from the reporting service. It
consumes real provisioned consumer evidence and exercises matching, mismatching,
incomplete, stale, tampered and fully rehashed contradictory bundles.

`scripts/qualify_engineering_report.py` first checks the embedded consumer
acceptance, then independently checks report arguments, copied bytes, receipts,
findings, source pointers, graph link meanings and claim limits. Offline replay
checks consistency, not origin. Trusted exact-revision CI is a separate gate;
whole-command completion accounting is unchanged.
