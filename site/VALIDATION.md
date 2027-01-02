# Published guide validation

This record describes preparation of the current static GitHub Pages edition. It is
documentation validation, not formal verification or revision-bound acceptance evidence.

## Checked publication inputs

- `index.html` SHA-256: `4a474bb5e2a1836e184880a47fcd4cb0dec215c51f7b0ac31b9ec8d8ba559dd9`
- `FORMALSPECGEN_USER_GUIDE.html` SHA-256: `f623af429e3af30033dae8dde5c32b2b4e591c5e4a450e192a6fa077d06f5876`
- `command_inventory.json` SHA-256: `1a86eff4fdb8d6360afe467141a837edbb61efedc9bd2310c3309b79360077a3`
- `mcp_capabilities.json` SHA-256: `4d676aa1a19d265d9af7b00e0a7f1f3ede8066c21bd356c7d2cd9cfdbc288eef`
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
