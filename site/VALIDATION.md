# Published guide validation

This record describes preparation of the current static GitHub Pages edition. It is
documentation validation, not formal verification or revision-bound acceptance evidence.

## Checked publication inputs

- `index.html` SHA-256: `565c003e35d7feff8b22b0e5cdf1f4dd4c77f8f2b0fcc0031c2c851fddc50da1`
- `FORMALSPECGEN_USER_GUIDE.html` SHA-256: `accd181be016dfad7e66334b5de5ddb673df54506e0b3f80a416486ed653ba75`
- `command_inventory.json` SHA-256: `fc2200990a97786dc67b4d891095511c2c52632c1037da4a3acec3b8f4cb0f98`
- `mcp_capabilities.json` SHA-256: `5c2aaf0b18039c65f84a6eafcc10e4b8f2b93149972c9d7d9a04ba3551b49ab4`
- Parsed HTML element IDs: 27
- Same-page fragment links checked: 22
- Missing same-page targets: none
- Duplicate element IDs: none
- Linked publication files: `command_inventory.json`, `mcp_capabilities.json`,
  `VALIDATION.md`, `FORMALSPECGEN_USER_GUIDE.html`, and the archived `91c6790` guide
- Operating-manual IDs: 213; local links and cross-page fragments checked
- All 50 command-reference and index admission labels generated from the live inventory
- Unexpected relative assets: none
- Handwritten verification, analysis, refactoring, and traceability MCP payloads validated through application request models
- Current landing-page CLI examples parsed against the real CLI: 25

## Scope limits

- External URLs were retained but not fetched as part of publication validation.
- Detailed manual recipes and source references originate at 91c6790; their formal workflows were not rerun.
- No compiler, verifier, generated program, provider, or MCP transport was run.
- Static handler schemas do not replace runtime MCP discovery acceptance.
- Completion claims must be checked against the linked revision-bound CI evidence.
