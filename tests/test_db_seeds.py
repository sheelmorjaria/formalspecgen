# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""PostgreSQL sample data controls, including hostile provider values."""
from __future__ import annotations

import pytest

from pipeline.db_seeds import example_rows, seed_sql


def _table(name, fields, pk=("id",), fks=(), fds=(), nullable=()):
    return {"name": name,
            "columns": [{"name": col, "type": kind, "nullable": col in nullable}
                        for col, kind in fields.items()],
            "pk": list(pk), "fks": list(fks), "fds": list(fds)}


def test_example_rows_are_repeatable_and_render_parents_first():
    product = _table("product", {"id": "bigint", "name": "text", "category_name": "text",
                                 "sku": "text", "unit_price": "numeric"})
    lines = _table("order_line", {"order_id": "integer", "product_id": "bigint",
                                  "store_name": "text", "city": "text", "ordered_on": "date",
                                  "quantity": "integer", "status": "text", "customer_name": "text",
                                  "email": "text", "note": "text", "active": "boolean",
                                  "created_at": "timestamptz", "shipping_fee": "integer"},
                   pk=("order_id", "product_id"),
                   fks=[{"columns": ["product_id"], "table": "product", "references": ["id"]}])
    tables = [lines, product]
    rows = example_rows(tables)
    assert rows == example_rows(tables)
    assert len(rows["product"]) == len(rows["order_line"]) == 4
    assert rows["product"][0] == {"id": 1, "name": "Canvas tote", "category_name": "Accessories",
                                  "sku": "REF-101", "unit_price": 18.50}
    assert rows["order_line"][0]["email"] == "maya.chen@example.com"
    assert rows["order_line"][0]["store_name"] == "Stonegate Market"
    sql = seed_sql(tables, rows)
    assert sql.startswith('INSERT INTO "product"')
    assert sql.count("INSERT INTO") == 2
    assert 'INSERT INTO "order_line"' in sql
    assert "TRUE" in sql and "FALSE" in sql


def test_boolean_determinants_and_overlapping_composite_references():
    # Two differently named parent keys constrain a shared nullable child column.
    tables = [_table("a", {"code": "text", "region": "boolean"}, pk=("code", "region")),
              _table("b", {"label": "text"}, pk=("label",)),
              _table("c", {"id": "integer", "ref": "text", "region": "boolean", "rate": "numeric"},
                     nullable=["ref"],
                     fks=[{"columns": ["ref", "region"], "table": "a",
                           "references": ["code", "region"]},
                          {"columns": ["ref"], "table": "b", "references": ["label"]}],
                     fds=[{"left": ["region"], "right": ["rate"]}])]
    rows = example_rows(tables)
    assert len(rows["c"]) == 2
    assert rows["a"][0]["code"] == rows["b"][0]["label"] == rows["c"][0]["ref"]
    assert seed_sql(tables, rows)
    rows["c"][0]["region"] = False
    with pytest.raises(ValueError, match="no matching a row"):
        seed_sql(tables, rows)
    # MATCH SIMPLE allows a missing component. The FD still applies.
    rows["c"][0]["ref"] = None
    with pytest.raises(ValueError, match="functional dependency"):
        seed_sql(tables, rows)
    rows["c"][0]["rate"] = rows["c"][1]["rate"]
    assert "NULL" in seed_sql(tables, rows)


def test_preserve_text_as_data_and_honor_integer_bounds():
    tables = [_table("order", {"id": "integer", "ref": "bigint", "label": "text"})]
    hostile = "O'Brien\\'); DROP TABLE x; --\r\n\\echo injected\t☕"
    rows = {"order": [{"id": -(2**31), "ref": 2**53 - 1, "label": hostile}]}
    assert seed_sql(tables, rows) == (
        'INSERT INTO "order" ("id", "ref", "label") VALUES\n'
        "  (-2147483648, 9007199254740991, "
        r"E'O''Brien\\''); DROP TABLE x; --\r\n\\echo injected\t☕');" + "\n")


def test_shared_determinant_referenced_both_directly_and_transitively():
    customer = {"columns": ["id"], "table": "customer", "references": ["id"]}
    buyer = dict(customer, table="buyer")
    tables = [_table("customer", {"id": "text"}),
              _table("buyer", {"id": "text"}, fks=[customer]),
              _table("member", {"id": "text"}, fks=[buyer, customer])]
    assert seed_sql(tables, example_rows(tables)).count("INSERT INTO") == 3


@pytest.mark.parametrize("bad", [None, [], {}, {"t": [], "extra": []}])
def test_exact_table_set_required(bad):
    with pytest.raises(ValueError, match="declared tables"):
        seed_sql([_table("t", {"id": "integer"})], bad)


@pytest.mark.parametrize("bad", [
    [], {}, [None], [{"note": "missing id"}], [{"id": 1, "note": "extra"}],
    [{"id": i} for i in range(21)], [{"id": 1}, {"id": 1}],
])
def test_reject_bad_row_shapes_counts_and_duplicate_primary_keys(bad):
    with pytest.raises(ValueError):
        seed_sql([_table("t", {"id": "integer"})], {"t": bad})


@pytest.mark.parametrize("kind,value", [
    ("integer", None), ("integer", True), ("integer", 1.0), ("integer", 2**31),
    ("bigint", -(2**63) - 1), ("bigint", 2**53), ("bigint", -(2**53)),
    ("numeric", 2**53), ("numeric", -1e20), ("numeric", 2**512), ("numeric", False),
    ("numeric", float("nan")), ("numeric", float("inf")), ("numeric", "1.2"),
    ("boolean", "true"), ("boolean", 1), ("text", ["value"]), ("text", {"a": 1}),
    ("text", "\x00"), ("text", "\ud800"), ("text", "x" * 513), ("date", "2025-02-29"),
    ("date", "2024-01-01 00:00"), ("timestamptz", "2026-04-02T12:00:00"),
    ("timestamptz", "2026-04-02T12:00:00+10:60"),
    ("timestamptz", "0001-01-01T00:00:00+01:00"),
])
def test_reject_malformed_values(kind, value):
    with pytest.raises(ValueError, match=f"t row 1 has invalid {kind} in id"):
        seed_sql([_table("t", {"id": kind})], {"t": [{"id": value}]})


@pytest.mark.parametrize("kind,first,second", [
    ("timestamptz", "2026-04-02T11:00:00+01:00", "2026-04-02T10:00:00.000000Z"),
    ("numeric", 1, 1.0),
])
def test_duplicate_checks_match_stored_postgresql_values(kind, first, second):
    with pytest.raises(ValueError, match="duplicate primary key"):
        seed_sql([_table("t", {"id": kind})], {"t": [{"id": first}, {"id": second}]})
