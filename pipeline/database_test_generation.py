# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Deterministic constraint tests for the initial schema; no SQL is executed."""
from .db_seeds import _literal, example_rows, seed_sql


def generate_constraint_tests(report, bindings):
    tables = report["model"]["tables"]
    rows = example_rows(tables)
    setup = report["initial"]["ddl"] + "\n" + seed_sql(tables, rows)
    cases, unsupported = [], []

    def add(table, kind, columns, sql, expected):
        cases.append({"id": f"DB-{len(cases) + 1:04d}", "table": table,
                      "kind": kind, "columns": columns, "sql": sql,
                      "expected_sqlstate": expected,
                      "requirement_ids": sorted({b["requirement_id"] for b in bindings
                          if b["table"] == table and set(b["columns"]) <= set(columns)}),
                      "executed": False})

    for table in tables:
        name = table["name"]
        row = rows[name][0]
        where = " AND ".join(f'"{c}" = {_literal(row[c])}' for c in table["pk"])
        first = table["pk"][0]
        add(name, "valid-row", list(row),
            f'UPDATE "{name}" SET "{first}" = "{first}" WHERE {where};', "00000")
        columns = ", ".join(f'"{c}"' for c in row)
        values = ", ".join(_literal(v) for v in row.values())
        add(name, "duplicate-primary-key", table["pk"],
            f'INSERT INTO "{name}" ({columns}) VALUES ({values});', "23505")
        for column in table["columns"]:
            if not column["nullable"]:
                field = column["name"]
                add(name, "not-null", [field],
                    f'UPDATE "{name}" SET "{field}" = NULL WHERE {where};', "23502")
        for fk in table["fks"]:
            parent = {tuple(r[c] for c in fk["references"]) for r in rows[fk["table"]]}
            types = {c["name"]: c["type"] for c in table["columns"]}
            values = [row[c] for c in fk["columns"]]
            replacement = None
            for i, field in enumerate(fk["columns"]):
                kind = types[field]
                candidates = {"boolean": (True, False), "text": ("__fsg_missing_parent__",),
                              "date": ("1900-01-01",), "timestamptz": ("1900-01-01T00:00:00Z",)}.get(kind, (-2147483648,))
                for value in candidates:
                    proposed = list(values)
                    proposed[i] = value
                    if tuple(proposed) not in parent:
                        replacement = proposed
                        break
                if replacement is not None:
                    break
            if replacement is None:
                unsupported.append({"table": name, "kind": "foreign-key", "columns": fk["columns"],
                                    "reason": "No missing parent key in the supported fixture domain."})
                continue
            assignment = ", ".join(f'"{c}" = {_literal(v)}' for c, v in zip(fk["columns"], replacement))
            add(name, "missing-parent", fk["columns"],
                f'UPDATE "{name}" SET {assignment} WHERE {where};', "23503")
    return {"schema": "formalspecgen-database-test-plan-v1", "schema_stage": "initial",
            "setup_sql": setup, "cases": cases, "unsupported": unsupported,
            "tests_executed": False, "transaction_policy": "fresh-setup-per-case-and-rollback",
            "limitations": ["Requirement links are caller-declared associations, not semantic proofs.",
                            "Tests cover declared PK, FK and NOT NULL constraints only.",
                            "CHECK, business transitions, migrations and concurrency are outside scope.",
                            "Expected SQLSTATE values are specifications, not observed results."]}
