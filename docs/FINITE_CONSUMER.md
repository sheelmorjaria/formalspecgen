# Finite consumer generation and isolated conformance

The next step after [complete symbolic projection](COMPLETE_ACTION_PROJECTION.md)
is checking what a consumer actually returns for every declared input. The
`finite-consumer` workflow connects captured requirements/table bindings, a
preserved projection, deterministic CommonJS generation, isolated execution and
an independently enumerated finite oracle.

## Interface and handoff

Use the same `formalspecgen-rules-action-projection-v1` specification as
`reason check-actions`. No new provider permission is requested.

```bash
formalspecgen reason generate-consumer spec.json --publish --json -
```

MCP calls `analyse_projection(operation="generate-consumer", source="spec.json",
publish=True)`. Generation is non-executing. A nonempty, preserved projection is
required; information loss and empty domains do not produce a consumer.

A successful result publishes `consumer.cjs` and returns an exact `next_request`
for MCP `analyse_projection`, including `operation: "test-consumer"`, the original
specification digest, the published consumer path and its exact byte digest.
Use those values directly. CLI users pass the same bindings:

```text
formalspecgen reason test-consumer spec.json --publish --json -
  --expected-input-sha256 <returned specification digest>
  --consumer <returned consumer path>
  --expected-consumer-sha256 <returned consumer digest>
```

The request captures the specification, table, catalogue and implementation once.
Changing any accepted source requires deliberately accepting its new digest.
`--consumer` and `--expected-consumer-sha256` are valid only for `test-consumer`;
both are mandatory there. The consumer can be an explicitly supplied alternative
implementation. Published evidence is never replaced.

The [curated example](../examples/finite-consumer/README.md) includes the unchanged
refusal/missing-obligation regression. Its catalogue remains a candidate; source
control and this walkthrough do not authenticate stakeholder review.

## Consumer contract

A CommonJS file exports synchronous `decide(input)`, returning an array of unique
action identifiers. Inputs are immutable objects containing the declared typed
variables. The trusted driver invokes it once for each admissible input, in the
declared order, within one fresh process. A different order, concurrent histories
or inputs outside this finite grid are outside the result's scope.

Returned arrays are compared as sets. The expected set contains the exact outcome
and every obligation on the source rule. Missing, extra and wrong identifiers are
mismatches. Duplicate or malformed identifiers, incomplete case coverage, extra
protocol fields and malformed JSON invalidate the output. An exception, early
exit, resource limit or unenforced execution cannot become a passing result.

The generated consumer evaluates the selected typed predicates and uses a
lookup table over preserved signatures. A signature not present in the checked
cases has no default action. This is a finite implementation, not a general
requirements interpreter.

## Independent oracle and isolation

The host oracle separately enumerates the captured source table with its own
comparison and row-selection code. It must agree with the projection's captured
case bindings before testing can start. The execution snapshot contains only:

- the digest-bound consumer;
- input case IDs and typed inputs;
- the trusted driver;
- the pinned Node executable.

The table, requirement catalogue, projection audit and expected output oracle are
not supplied to the executing process. The expected outputs remain on the host.
A consumer may itself encode decisions; passing a finite test does not establish
how it obtained its outputs or generalize beyond the tested inputs.

The Linux x86-64 runtime is Node **24.21.0**, SHA-256
`7fde7b8afa198da66257f42ee2001d874c7355631e6d1579a5fb5ef1f246df4c`.
Set `FORMALSPECGEN_CONSUMER_NODE` to the operator-controlled executable outside
the agent workspace. A caller cannot choose an executable, module export, shell
command or policy. Testing requires `external_execution` plus read, new-output
and evidence-publication permissions. Generation requires only the latter three.

The strict executor enforces network denial, a read-only input snapshot, delegated
cgroup-v2 controls, 10 seconds, 256 MiB memory, 32 processes, 1 MB output and bounded
temporary/work directories. Node additionally permits filesystem reads only under
`/input`. Missing isolation fails closed. The 256-case/eight-predicate bounds from
projection remain; consumers are limited to 128,000 bytes and sources share the
existing 2 MB capture budget. There is no sampling or unrestricted-shell fallback.

## Results and claim boundaries

| Status | Meaning |
|---|---|
| `CONSUMER_GENERATED` | Immutable deterministic candidate and continuation; no tests executed |
| `CONSUMER_TESTED` | Every declared admissible input returned exactly the expected set |
| `CONSUMER_MISMATCH` | Execution completed, but at least one observed set differed |
| `PROJECTION_LOSS` / `NO_CASES` | No execution and no passing consumer decision |
| `CONSUMER_OUTPUT_INVALID` | No complete valid output protocol to compare |
| Execution/resource/publication failure | Request unsatisfied; retained observations remain explicit |

`tests_executed` becomes true only after a complete, valid output protocol is
compared. It can be true alongside `CONSUMER_MISMATCH`. `outputs_match` is null
when no complete comparison exists. The generation receipt and evidence ledger
record those same states. Successful publication is distinct from execution.

Every status remains **`NO_PROOF`**. Exhaustively comparing this declared finite
grid is runtime evidence, not a Rust/Lean proof, source/model refinement, or
assurance that the original prose is adequate. Returning `ACTION-notify` does not
establish that a real notification was delivered. `actual_effects_checked`,
`review_authenticated`, `source_refinement_proved` and domain action authority
remain false. No promotion/signing permissions are granted.

A first mismatch contains the input, rule, expected and observed action sets,
missing/unexpected identifiers and exact source requirement spans, with Unicode
code-point units and source-document text digests. All comparisons are retained,
not merely the first failure. The bundle also retains original sources, model,
audit, host oracle, consumer, input cases, raw output, enforced execution
observation, generation receipt and ledger.

## Qualification

`tests/test_finite_consumer_transport.py` exercises a separately installed wheel
through actual CLI and MCP calls, including the exact generated continuation,
both omitted obligations, invalid output, missing runtime, timeout, lost
projection, stale implementation digest and missing publication. The curated
qualification table exercises all six comparison operators and a field-to-field
comparison. Set `FORMALSPECGEN_REQUIRE_CONSUMER_ACCEPTANCE=1` in provisioned jobs;
a skip never qualifies execution.

`scripts/qualify_finite_consumer.py` checks exact revision/tree, captured fixtures,
actual arguments, output sets against independent fixture truth, snapshot/runtime
and policy identities, source-linked mismatches, receipts and ledger bindings.
Offline replay checks internal consistency; it does not authenticate a bundle's
origin. Trusted CI provenance remains a separate requirement. Whole-command parity
is unchanged by this additional profile.

## Report the retained result

Pass the returned publication manifest and accepted digest to an
[engineering evidence report](ENGINEERING_EVIDENCE_REPORTS.md). That operation
checks captured input bindings and retained findings; it runs no consumer and
grants no authenticity, approval or evidence-reuse authority.
