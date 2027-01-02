# Published guide validation

This record describes preparation of the current static GitHub Pages edition. It is
documentation validation, not formal verification or revision-bound acceptance evidence.

## Checked publication inputs

- `index.html` SHA-256: `7dde3ceac6eb41536d0f339b9ab7c19e6a04c1fbc4e0db31e97f9caf8713e467`
- `FORMALSPECGEN_USER_GUIDE.html` SHA-256: `d55985bf9fdaab10df006978391f902df1eb71b02c35db3944000516c318e739`
- `command_inventory.json` SHA-256: `c5460c1c74760937ca900af63fbb617b48a008955b6561e0a883195acc885411`
- `mcp_capabilities.json` SHA-256: `bb41703ba878af6b36500df39d99db98b2d155e914890c21a12f05b7b8a4b73a`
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
