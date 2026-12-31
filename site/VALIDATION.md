# Published guide validation

This record describes preparation of the current static GitHub Pages edition. It is
documentation validation, not formal verification or revision-bound acceptance evidence.

## Checked publication inputs

- `index.html` SHA-256: `ea4130c3e4e2821d2b258086fc1a938b5221ae9d3a4bc488e45dd768813bd507`
- `FORMALSPECGEN_USER_GUIDE.html` SHA-256: `3ebc39bb8cc8ff1fdf49d438ae46d03398382d766ba13069a73dde03b859f146`
- `command_inventory.json` SHA-256: `d50a2ac0c955d233f256629655c8171ef37ef9ac7956b9b1df27276df48e4f6e`
- `mcp_capabilities.json` SHA-256: `528aa730061338c57a7274543850e74d272842e9e2e62be15aa230b465a7ac27`
- Parsed HTML element IDs: 27
- Same-page fragment links checked: 22
- Missing same-page targets: none
- Duplicate element IDs: none
- Linked publication files: `command_inventory.json`, `mcp_capabilities.json`,
  `VALIDATION.md`, `FORMALSPECGEN_USER_GUIDE.html`, and the archived `91c6790` guide
- Operating-manual IDs: 211; local links and cross-page fragments checked
- All 48 command-reference and index admission labels generated from the live inventory
- Unexpected relative assets: none
- Handwritten verification, analysis, refactoring, and traceability MCP payloads validated through application request models
- Current landing-page CLI examples parsed against the real CLI: 25

## Scope limits

- External URLs were retained but not fetched as part of publication validation.
- Detailed manual recipes and source references originate at 91c6790; their formal workflows were not rerun.
- No compiler, verifier, generated program, provider, or MCP transport was run.
- Static handler schemas do not replace runtime MCP discovery acceptance.
- Completion claims must be checked against the linked revision-bound CI evidence.
