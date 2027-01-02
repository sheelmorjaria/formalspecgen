# Published guide validation

This record describes preparation of the current static GitHub Pages edition. It is
documentation validation, not formal verification or revision-bound acceptance evidence.

## Checked publication inputs

- `index.html` SHA-256: `e58ad71093226ddc0783ca0f2fb215e9dcd3d4a8ec1f0b1978b312f86a39f2c4`
- `FORMALSPECGEN_USER_GUIDE.html` SHA-256: `3f405aa9600d24cc171560e63d4ee4cef99f12fa8690b308568bb47115e14d47`
- `command_inventory.json` SHA-256: `1bd9d4f10c0fb6e0c839239d96f5774ae36cfdcb5dfa96f69035b56c5ab92a52`
- `mcp_capabilities.json` SHA-256: `e17113eb6f830263e2d66d58ebd9e059a5883d13c5abf3aae30084af5f707bb2`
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
