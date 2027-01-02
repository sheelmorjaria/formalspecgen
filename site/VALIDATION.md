# Published guide validation

This record describes preparation of the current static GitHub Pages edition. It is
documentation validation, not formal verification or revision-bound acceptance evidence.

## Checked publication inputs

- `index.html` SHA-256: `d3f5802508807b1e56ecb2fefc89bd0cdc7a244bd0326f2b9a81a1953517c333`
- `FORMALSPECGEN_USER_GUIDE.html` SHA-256: `b5529fbfdd221936ae74f33365bfcefd3f893c59dc60002c1241fe5264b84c2b`
- `command_inventory.json` SHA-256: `7a726b85908970b45c70dad211213bed43715591bebf166b58b4e5a89456c3d0`
- `mcp_capabilities.json` SHA-256: `300b023364d2f80c0e0750b19dd09be6a7d5b670617f3675b7e76117c987364c`
- Parsed HTML element IDs: 28
- Same-page fragment links checked: 22
- Missing same-page targets: none
- Duplicate element IDs: none
- Linked publication files: `command_inventory.json`, `mcp_capabilities.json`,
  `VALIDATION.md`, `FORMALSPECGEN_USER_GUIDE.html`, and the archived `91c6790` guide
- Operating-manual IDs: 214; local links and cross-page fragments checked
- All 51 command-reference and index admission labels generated from the live inventory
- Unexpected relative assets: none
- Handwritten verification, analysis, refactoring, and traceability MCP payloads validated through application request models
- Current landing-page CLI examples parsed against the real CLI: 25

## Scope limits

- External URLs were retained but not fetched as part of publication validation.
- Detailed manual recipes and source references originate at 91c6790; their formal workflows were not rerun.
- No compiler, verifier, generated program, provider, or MCP transport was run.
- Static handler schemas do not replace runtime MCP discovery acceptance.
- Completion claims must be checked against the linked revision-bound CI evidence.
