# Published guide validation

This record describes preparation of the current static GitHub Pages edition. It is
documentation validation, not formal verification or revision-bound acceptance evidence.

## Checked publication inputs

- `index.html` SHA-256: `65a92a9319cdde35f10a4577d0ac90558e0c6da2e26b7c733f9abcee16b49bf4`
- `FORMALSPECGEN_USER_GUIDE.html` SHA-256: `10bf9f46fed92e2016e890982721900ce3eb7526c1ba314b25495b45a2640c86`
- `command_inventory.json` SHA-256: `54899afbc0aa9c5dc27d330a41fd1d1aa54582660519609ccd61523932794e44`
- `mcp_capabilities.json` SHA-256: `e5ae9875daf3aaec43d7dc1fa04b9158dd9f0506f9ec4edee573868e320002d1`
- Parsed HTML element IDs: 27
- Same-page fragment links checked: 22
- Missing same-page targets: none
- Duplicate element IDs: none
- Linked publication files: `command_inventory.json`, `mcp_capabilities.json`,
  `VALIDATION.md`, `FORMALSPECGEN_USER_GUIDE.html`, and the archived `91c6790` guide
- Operating-manual IDs: 212; local links and cross-page fragments checked
- All 49 command-reference and index admission labels generated from the live inventory
- Unexpected relative assets: none
- Handwritten verification, analysis, refactoring, and traceability MCP payloads validated through application request models
- Current landing-page CLI examples parsed against the real CLI: 25

## Scope limits

- External URLs were retained but not fetched as part of publication validation.
- Detailed manual recipes and source references originate at 91c6790; their formal workflows were not rerun.
- No compiler, verifier, generated program, provider, or MCP transport was run.
- Static handler schemas do not replace runtime MCP discovery acceptance.
- Completion claims must be checked against the linked revision-bound CI evidence.
