# Versioned language-bound judge profiles — phase 1

FormalSpecGen now declares language/backend/mode identities independently of MCP invocation profiles. This is a registration and compatibility foundation, not the addition of new executable language support.

## Read-only discovery

```bash
formalspecgen capabilities verify --json -
```

The equivalent MCP call is `describe_capabilities(name="verify")`. Both return `judge_registry`, with an independent canonical digest. Existing capability identifiers and the original capability-registry digest retain their meaning. No workspace file, provider, executable, plugin or deployment configuration is consulted. The command and MCP argument surfaces are unchanged.

Three versions describe different contracts:

- `formalspecgen-judge-registry-v1`: the catalogue envelope.
- `formalspecgen-judge-profile-v1`: one language/backend/mode declaration.
- `decision_policy_schema`: existing policy **1**, or reserved candidate policy **2**.

The registry contains nine existing verification routes and twenty proposed profiles. The nine existing routes describe Java/JML OpenJML parse/check/ESC, Rust rustc parse/check, Rust Prusti/Kani ESC, C Frama-C ESC and C++ ESBMC ESC. They retain existing policy-v1 maxima, including `BOUNDED_CPP_PROOF` only for C++/ESBMC/ESC. This metadata is not a new deployment or workflow qualification receipt.

The proposed profiles cover Dafny, Ada/SPARK, Python (Nagini, ESBMC, CrossHair, AST, mypy and pytest), PostgreSQL/pgTAP, SQL/VeriEQL, Go/Gobra, Scala/Stainless, Haskell/LiquidHaskell, OCaml/Cameleer, WhyML/Why3, F-star, Kotlin/Jimple, C#/Coyote, TypeScript/LemmaScript and Solidity/SMTChecker. These are roadmap declarations. Their method labels describe intended evaluation, not an established FormalSpecGen capability.

Every proposed profile has:

```json
{
  "decision_policy_schema": 2,
  "qualification": "REGISTERED",
  "maximum_claim": "NO_PROOF",
  "implementation": "NOT_IMPLEMENTED",
  "installation": "NOT_ASSESSED",
  "readiness": "NOT_ASSESSED",
  "workflow_qualification": "NOT_ASSESSED",
  "invocation_authorized": false,
  "normalization_verified": false
}
```

Documentation URLs are references, not artifact download URLs or version pins. No new judge versions, containers, dependency manifests or installers are introduced here.

## Language binding and the ESBMC boundary

`resolve_profile` requires language, backend and mode together. An optional profile identifier must match all three. Only documented aliases are accepted: JML maps to Java, C++ to cpp, Ada to the restricted SPARK profile, C# to csharp and F-star spelling `f*` to fstar. Case folding, suffix guessing and backend-only language inference are not performed.

| Explicit selection | Declared ceiling | Compatibility outcome |
| --- | --- | --- |
| cpp / esbmc / esc / v1 | BOUNDED_CPP_PROOF | Existing v1 classification only |
| python / esbmc / bounded / v2 | NO_PROOF | PROFILE_NOT_QUALIFIED |
| python / esbmc / esc | No matching profile | PROFILE_REJECTED |
| Python pair with C++ profile ID | No matching profile | PROFILE_REJECTED |

`profile_policy.decide_profile_result` is an **opt-in compatibility/diagnostic API**. It checks selected and reported identities before delegating a known v1 route to the existing classifier. All v2 profiles are rejected even if supplied observations assert successful exit, complete obligations and a proof claim. Unknown or mismatched profiles fail closed. Profile metadata cannot be used to promote a route or widen its claim ceiling.

This API does not establish source identity, execution isolation, authenticity or obligation completeness. It is not wired into production verification dispatch in phase 1. Existing dispatch continues to reject unsupported source languages; adding a registry entry does not enable `verify --language`, new CLI backend flags or MCP execution. Future adapters must use the language-bound route and separately pass admission and execution qualification.

## Preserved v1 policy and normalization

The existing `verification_policy.py`, native claim-core adapter, native policy schema and Rust/Lean qualification remain unchanged. The profile gate itself has **no Rust/Lean correspondence proof**. No policy-v2 positive classifier is supplied or claimed as qualified.

Policy v1 permits unknown obligation completeness under some successful observations. Therefore legacy metadata reports `obligation_accounting_required: false`; it must not advertise stricter accounting than the implementation enforces. Raw malformed values such as the string `"false"`, numeric zero or an absent flag retain their existing interpretation. This is a documented boundary, not a newly endorsed normalization policy.

For proposed deductive/bounded profiles, `obligation_accounting_required: true` is a future qualification requirement. It cannot confer authority while the profile remains REGISTERED. Strict typed normalization and its Rust/Lean correspondence must be specified and qualified separately before any new positive policy-v2 claims.

## Qualification sequence

1. Register language, backend, method and explicit scope with NO_PROOF.
2. Pin redistributable compatible tool/solver/runtime artifacts with hashes and durable acquisition.
3. Add discovery probes without equating availability with verification success.
4. Implement bounded, isolated diagnostic execution with a NO_PROOF ceiling.
5. Test positive, negative, unsupported, incomplete, timeout and malformed-report cases.
6. Specify normalization and qualify any policy-v2 Rust/Lean changes independently.
7. Add shared installed CLI/MCP transport, permission and receipt-binding acceptance.
8. Require exact-revision provisioned CI and replay its retained evidence before raising a ceiling.

Native Dafny is the next proposed adapter package. SPARK, Python and database execution remain separate migrations. Tool-specific reports, bounds, source correspondence and complete obligations must be established independently; successful process exit alone is insufficient.

This milestone does not change the CLI inventory or claim another complete workflow. Local tests and future CI qualification of this registry are distinct from qualification of any external judge profile.
