# Published guide validation

This record describes preparation of the current static GitHub Pages edition. It is
documentation validation, not formal verification or revision-bound acceptance evidence.

## Checked publication inputs

- `index.html` SHA-256: `6804b8107c0971e734549a4496e9028b4cb62de7de92262b87a0283621746548`
- `FORMALSPECGEN_USER_GUIDE.html` SHA-256: `3007710183f770715be6ab74fd5b909aec43e7450268bf0f978d52d04615f53b`
- `command_inventory.json` SHA-256: `51fb84617e9329df86f275837779c8a89419061ac470c96190de067e34624058`
- `mcp_capabilities.json` SHA-256: `50f7e42b3e3b95e2a82f9f0328b10018e72f0f7007b88cf7c4bdb97297faa3a0`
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
