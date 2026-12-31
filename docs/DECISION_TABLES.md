# Finite decision tables v1

The `rules` CLI and `rules_workflow` MCP adapter share a deterministic service. `example` supplies inventory rules, `check` analyses a captured table, and `derive-tests` also returns an unexecuted JSON test plan. No provider, runtime, database or verifier is invoked.

The closed expression language supports conjunctions of typed comparisons against a constant or another variable. Boolean fields permit equality/inequality only. Integer fields declare at most sixteen values with magnitude at most one million. Each row selects exactly one declared outcome and optional obligations. Omitted conditions are wildcards; there is no first-match precedence.

The entire grid must fit 4,096 cases. Admission conservatively charges potential comparisons and row matching against an eight-million work ceiling. Requests can lower those limits. Exhaustion returns failure, not partial success. Admissibility predicates restrict the analysed subdomain; they are declarations, not independently verified assumptions. Vacuous domains are visible through an admissible count of zero.

Coverage gaps, overlaps and conflicts are counted over the complete admitted grid. A conflict means overlapping rows have unequal symbolic action sets, not that implemented effects have been analysed. Up to 32 witnesses per category are retained. Unreachable rows and redundant conditions are relative to this finite admissible scope.

Tests include reachable-row representatives, each declared field boundary, constant threshold neighbours and field-equality examples where admissible. Multiple conditions can share one test. Test IDs derive from canonical input values. A unique matching row supplies a DECLARED expected action set. Gaps use UNSPECIFIED and multiple matches use AMBIGUOUS, both with a null oracle. No generated test is executed; all claims remain NO_PROOF.

Optional catalogue linkage binds the exact captured requirements bytes and verifies referenced IDs. Whitespace changes require explicit rebinding. A standalone table cannot carry unbound requirement references. Catalogue and table share an aggregate two-megabyte input budget. Optional immutable publication retains both captured inputs and generator identities.

The inventory fixture intentionally exposes one redundant condition: quantity greater than nonnegative stock already implies positive quantity. Tests check this finding against an independent forty-case business oracle, including the quantity-equals-stock boundary.
