# Requirements Studio — candidate catalogue v1

`requirements_workflow` and `formalspecgen requirements` use the same typed service. Operations are `example`, `validate`, `lint` and `extract`. Example supplies a two-use-case inventory fixture. Validation and lint accept raw catalogue JSON or the catalogue from a generated result.

Records have stable prefixed identifiers, exact source spans, actors, named use cases, ordered main flows, anchored alternatives, preconditions, postconditions and requirement links. Offsets count Unicode characters, not UTF-8 bytes. References must match the captured text exactly. All catalogues remain `CANDIDATE`; caller metadata cannot authenticate review.

Extraction requires explicit provider permission, uses the configured compatible endpoint and enforces input/response bounds. MCP permits only the operator-configured model. No inference is contacted for example, validation or lint. Provider responses must pass the same schema and source checks; every proposed element is marked `AI_PROPOSED`.

Lint labels ambiguous words and likely duplicates as heuristics. It does not decide semantic consistency or adequacy. Optional immutable publication retains input bytes, generator identities and a `NO_PROOF` receipt. Generated catalogues can be fed back into validation and lint. No tests, implementation, promotion or external verifier are executed.

Local tests establish structural contracts and interface agreement. Exact-revision CI qualification is separate; admission is not whole-workflow completion.
