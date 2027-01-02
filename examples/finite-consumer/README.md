# Curated finite consumer walkthrough

The captured requirement document says stock refusals require notification and
authorization refusals require review. The table additionally declares the mapping
of reason codes 0, 1 and 2. Those code meanings remain explicit modelling
assumptions; prose alone does not establish them.

This is a source-controlled example for human review, not an authenticated
requirements approval. The catalogue retains `CANDIDATE` status. Adopt the model
only after reviewing its requirement text, rule bindings and code meanings.

Copy this directory into a disposable workspace. With a trusted installation:

```bash
formalspecgen reason generate-consumer spec.json --publish --json -
```

Use the exact returned `next_request.arguments` with MCP `analyse_projection`, or
pass its source, consumer, expected input digest and expected consumer digest to
`reason test-consumer --publish --json -`. Generation invokes no runtime. Testing
requires pinned Node and a provisioned strict executor; see
`docs/FINITE_CONSUMER.md` in the repository.

Every declared case must return its outcome plus every obligation identifier.
`missing-notify.cjs` and `missing-review.cjs` deliberately omit different obligations.
Testing either with its actual byte digest must return `CONSUMER_MISMATCH` and a
source-linked first mismatch, even though its refusal outcome is unchanged.

This tests returned identifiers, not external notification delivery or a real
authorization-review system. No runtime result authenticates review or establishes
specification adequacy, source refinement or deductive proof.
