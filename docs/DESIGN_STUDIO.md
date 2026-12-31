# Design Studio foundations

Design Studio adds traceable class, ER and sequential V2 state views. Database
Studio remains available as a local companion and under the same browser session.
The structured input is authoritative: M1 does not accept raw PlantUML, diagram
edits, providers, source extraction, deployment models or approval requests.

## Main CLI and MCP

```sh
formalspecgen diagram generate model.json --view class --publish --json -
formalspecgen diagram generate model.json --view erd --json -
formalspecgen diagram generate domains/v2/inventory.json --view state --json -
formalspecgen diagram validate model.json --view erd --json -
formalspecgen diagram trace model.json --view class --element RETURNED_ELEMENT_ID --expected-input-sha256 RETURNED_INPUT_SHA256 --json -
```

MCP `diagram_workflow` accepts the same `operation`, workspace `source`, `view`,
optional `element`, `expected_input_sha256`, `max_states`, `max_edges` and `publish`. Generation, structural
validation and tracing require no provider or external execution. Optional
publication uses the shared immutable ledger and designated output policy.

The versioned `formalspecgen-diagram-v1` model contains stable semantic element
IDs, captured input hashes and JSON-pointer references. Trace an ID returned by
this exact view to inspect its source values. Relational requirement links are
caller-declared associations, not proven correspondence. Class and ER views depict
schema tables and columns, not reverse-engineered object methods. FK arrows show
ordered dependencies without inventing cardinalities.

State views use the existing V2 guard/effect evaluator. M1 supports one actor,
void/unavailable operations, no concurrency protocol and no async execution.
Default hard ceilings are 64 states, 256 edges and 4,096 work items; request
`--max-states` and `--max-edges` may lower those bounds, only for state views.
Exhaustion fails without returning a partial successful diagram. Bounds and
structural checks are not TLC validation or proof of invariants.

All results remain `NO_PROOF`. Origin (`MODEL_DERIVED`), review
(`NOT_AUTHENTICATED`), formal validation (`NOT_PERFORMED`) and applicability
(`NOT_ASSESSED`) are independent fields. A caller's reviewed/accepted metadata is
not authenticated by rendering. No signing or promotion authority is introduced.

## Isolated passive SVG export

Use the optional locked installer profile outside the workspace:

```sh
python3 -m scripts.install_judges --profile diagram \
  --prefix /operator/tools --cache /operator/cache
export FORMALSPECGEN_PLANTUML_JAR=/operator/tools/plantuml.jar
formalspecgen diagram render model.json --view erd --publish --json -
```

Provision Java, Bubblewrap and delegated cgroup v2 first. The jar is pinned to
PlantUML 1.2026.10 and SHA-256
`e9bc9e6b2eb715e8c0c929f3dcb5fc1923be13f37599b09c293c66d354e88686`.
The request cannot choose another jar, executable or command. Java runs with a
network-denied strict policy, a 60-second timeout, 1 GiB memory and 128-task
ceiling; JVM heap is 512 MiB. Generated PlantUML, captured model and exact jar
bytes are bound into the execution snapshot. Rendering has a separate MCP
profile and requires explicit immutable publication.

SVG export rejects linked/active content, XML entity declarations, excessive
output and dimensions above 8,192 pixels. Captured stdout is bounded to 1 MB.
The published bundle retains `diagram.puml`, a successful passive `diagram.svg`,
`generated.json`, captured input, generation receipt and ledger manifest. Failed
execution retains observations and returns `RENDER_FAILED`, never success.
Publication failures remain unsuccessful. No unrestricted fallback is available.

## Local browser workbench

```sh
formalspecgen-design serve --install-assets
# Later, using the cached locked assets:
formalspecgen-design serve
```

Open the complete loopback URL, including its session fragment. Load a class,
ER or state example, paste/open a supported JSON model, then select an element
or a diagram node to inspect captured source references. Input changes clear
stale views. Exports are local preview JSON/passive SVG, not durable verification
receipts. Use the main workflow for immutable publication.

The Database Studio link keeps the same loopback session and token. Neither
browser interface acquires provider, approval, signing or live-database authority.
Rendering previews uses bundled local browser assets; it is not the strict server
renderer. Do not interpret preview output as enforced-execution evidence.

## Qualification

Run unit and installed-wheel tests, then provisioned CLI/MCP SVG acceptance and
browser navigation/export acceptance. Revision-bound acceptance must distinguish
model-derived data, source identity, rendering observations and review authority.
Registration does not complete the workflow's parity contract.
