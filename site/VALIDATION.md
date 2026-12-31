# Published guide validation

This record describes preparation of the current static GitHub Pages edition. It is
documentation validation, not formal verification or revision-bound acceptance evidence.

## Checked publication inputs

- `index.html` SHA-256: `a2fd753e72e016fdbf5aacca07609db251d34f2b52c226c81118c7b43be0fcb0`
- `FORMALSPECGEN_USER_GUIDE.html` SHA-256: `1a3ced737f9f46eb8456c73571fbbfad07c144603fc863aebfa41a834eef5ad5`
- `command_inventory.json` SHA-256: `aa4653f2996c8eaa84e6771b0d0c0179bd302269aa5ecbcae70b4af2fc900877`
- `mcp_capabilities.json` SHA-256: `8f79b2fb6f06db65fcd92e557049e15ffc9add9f78e5732d7bf4a22b3f0e6219`
- Parsed HTML element IDs: 24
- Same-page fragment links checked: 19
- Missing same-page targets: none
- Duplicate element IDs: none
- Linked publication files: `command_inventory.json`, `mcp_capabilities.json`,
  `VALIDATION.md`, `FORMALSPECGEN_USER_GUIDE.html`, and the archived `91c6790` guide
- Operating-manual IDs: 208; local links and cross-page fragments checked
- All 46 command-reference and index admission labels generated from the live inventory
- Unexpected relative assets: none
- Handwritten verification, analysis, refactoring, and traceability MCP payloads validated through application request models
- Current landing-page CLI examples parsed against the real CLI: 20

## Scope limits

- External URLs were retained but not fetched as part of publication validation.
- Detailed manual recipes and source references originate at 91c6790; their formal workflows were not rerun.
- No compiler, verifier, generated program, provider, or MCP transport was run.
- Static handler schemas do not replace runtime MCP discovery acceptance.
- Completion claims must be checked against the linked revision-bound CI evidence.
