# Published guide validation

This record describes preparation of the current static GitHub Pages edition. It is
documentation validation, not formal verification or revision-bound acceptance evidence.

## Checked publication inputs

- `index.html` SHA-256: `de8d5ecd7a711bc8e2b1b197ecd4c7ea7d82487913463b1ce281372121e727f0`
- `FORMALSPECGEN_USER_GUIDE.html` SHA-256: `36fcac568510576d69dc229e57965ce1f07ca2845ebf3ce8899b26e94f951e79`
- `command_inventory.json` SHA-256: `e07e37cf39f8e266f3524ef5ad52324715a1b2b2c41c409c3c6e57d98ff22c7a`
- `mcp_capabilities.json` SHA-256: `0c0b1c4f4affd053e959567f3b787494762d0a4d6559f9a92cd6f56d40ee3c76`
- Parsed HTML element IDs: 27
- Same-page fragment links checked: 22
- Missing same-page targets: none
- Duplicate element IDs: none
- Linked publication files: `command_inventory.json`, `mcp_capabilities.json`,
  `VALIDATION.md`, `FORMALSPECGEN_USER_GUIDE.html`, and the archived `91c6790` guide
- Operating-manual IDs: 210; local links and cross-page fragments checked
- All 47 command-reference and index admission labels generated from the live inventory
- Unexpected relative assets: none
- Handwritten verification, analysis, refactoring, and traceability MCP payloads validated through application request models
- Current landing-page CLI examples parsed against the real CLI: 25

## Scope limits

- External URLs were retained but not fetched as part of publication validation.
- Detailed manual recipes and source references originate at 91c6790; their formal workflows were not rerun.
- No compiler, verifier, generated program, provider, or MCP transport was run.
- Static handler schemas do not replace runtime MCP discovery acceptance.
- Completion claims must be checked against the linked revision-bound CI evidence.
