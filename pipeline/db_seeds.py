# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Synthetic fixtures and PostgreSQL INSERTs for a validated database model.

The schema comes from db_schema. Rows are untrusted JSON values, never SQL.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from decimal import Decimal

from .db_schema import topological


_PEOPLE = ("Maya Chen", "Eli Parker", "Nora Singh", "Leo Davis")
_GOODS = ("Canvas tote", "Desk lamp", "Pocket notebook", "Ceramic mug")
_DATES = ("2026-04-02", "2026-04-05", "2026-04-11", "2026-04-18")
_MAX_SAFE_INTEGER = 2**53 - 1  # Preserve key identity through browser JSON.


def _sample(table: str, column: dict, i: int):
    name, kind = column["name"], column["type"]
    word = name.split("_")[-1]
    if kind == "boolean":
        return i % 2 == 0
    if kind == "date":
        return _DATES[i]
    if kind == "timestamptz":
        return _DATES[i] + "T10:00:00Z"
    if kind in ("integer", "bigint", "numeric"):
        if word in ("price", "cost", "total", "amount", "fee"):
            return (18.50, 39.95, 6.25, 12.99)[i] if kind == "numeric" else (18, 40, 6, 13)[i]
        if word in ("quantity", "qty", "units"):
            return (2, 1, 5, 3)[i]
        return i + 1
    if word == "email":
        return _PEOPLE[i].lower().replace(" ", ".") + "@example.com"
    if word in ("name", "title"):
        owner = set((table if name == word else name).split("_"))
        if {"category", "categories"} & owner:
            return ("Accessories", "Lighting", "Stationery", "Kitchenware")[i]
        if {"store", "stores", "shop", "shops"} & owner:
            return ("Stonegate Market", "Abbey Lane", "Arcade Corner", "Quayside Goods")[i]
        if {"product", "products", "item", "items"} & owner:
            return _GOODS[i]
        return _PEOPLE[i]
    if word == "city":
        return ("York", "Bath", "Leeds", "Exeter")[i]
    if word in ("sku", "code"):
        return f"REF-{101 + i}"
    if word == "status":
        return ("Pending", "Confirmed", "Completed", "Cancelled")[i]
    return f"{name.replace('_', ' ').title()} {i + 1}"


def example_rows(tables: list[dict]) -> dict[str, list[dict]]:
    """Build related rows deterministically, including overlapping foreign keys."""
    ordered = topological(tables)
    # Related columns use a common generator even if multiple parents share
    # one child column. Every non-boolean generator has four distinct values.
    aliases = {}
    count = 4

    def root(key):
        while key in aliases:
            key = aliases[key]
        return key

    for table in ordered:
        name = table["name"]
        determinants = [table["pk"], *(fd["left"] for fd in table["fds"])]
        booleans = {c["name"] for c in table["columns"] if c["type"] == "boolean"}
        if any(booleans.issuperset(key) for key in determinants):
            count = 2
        for fk in table["fks"]:
            for source, target in zip(fk["columns"], fk["references"]):
                a, b = root((name, source)), root((fk["table"], target))
                if a != b:
                    aliases[a] = b

    columns = {(t["name"], c["name"]): c for t in ordered for c in t["columns"]}

    def value(table, field, i):
        key = root((table, field))
        return _sample(key[0], columns[key], i)

    return {
        t["name"]: [
            {c["name"]: value(t["name"], c["name"], i) for c in t["columns"]}
            for i in range(count)
        ]
        for t in ordered
    }


def _checked(column: dict, value):
    """Canonicalize values before comparison so timestamp offsets agree."""
    kind = column["type"]
    if value is None and column["nullable"]:
        return None
    if kind == "boolean" and type(value) is bool:
        return value
    if kind in ("integer", "bigint") and type(value) is int:
        if abs(value) <= _MAX_SAFE_INTEGER and (kind == "bigint" or -(2**31) <= value < 2**31):
            return value
    if kind == "numeric" and type(value) in (float, int) and abs(value) <= _MAX_SAFE_INTEGER:
        return Decimal(str(value))
    if type(value) is str and len(value) <= 512:
        if kind == "text" and "\x00" not in value:
            value.encode("utf-8")  # Reject unpaired surrogate code points.
            return value
        if kind == "date" and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
            return datetime.fromisoformat(value).date().isoformat()
        if kind == "timestamptz" and re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:0[0-9]|1[0-4]):[0-5][0-9])", value):
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return stamp.astimezone(timezone.utc).isoformat()
    raise ValueError(f"expected {kind}")


def _literal(value) -> str:
    if value is None:
        return "NULL"
    if type(value) is bool:
        return "TRUE" if value else "FALSE"
    if type(value) is str:
        escaped = (value.replace("\\", "\\\\").replace("'", "''")
                   .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t"))
        return "E'" + escaped + "'"
    return str(value)  # Only checked integers and finite Decimal values.


def _key(row, names):
    return tuple(row[col] for col in names)


def _validate_rows(table, records, keys):
    name = table["name"]
    if type(records) is not list or not 1 <= len(records) <= 20:
        raise ValueError(f"{name} requires 1 to 20 sample rows")
    columns = {c["name"]: c for c in table["columns"]}
    keys[name] = set()
    dependencies = [(fd, {}) for fd in table["fds"]]
    for index, record in enumerate(records, 1):
        label = f"{name} row {index}"
        if type(record) is not dict or record.keys() != columns.keys():
            raise ValueError(f"{label} must contain exactly the declared columns")
        row = {}
        for field, column in columns.items():
            try:
                row[field] = _checked(column, record[field])
            except (ValueError, OverflowError) as exc:
                raise ValueError(f"{label} has invalid {column['type']} in {field}") from exc
        pk = _key(row, table["pk"])
        if pk in keys[name]:
            raise ValueError(f"{label} has a duplicate primary key")
        keys[name].add(pk)
        for fk in table["fks"]:
            ref = _key(row, fk["columns"])
            if None not in ref and ref not in keys[fk["table"]]:
                raise ValueError(f"{label} has no matching {fk['table']} row")
        for fd, seen in dependencies:
            left, right = _key(row, fd["left"]), _key(row, fd["right"])
            if seen.setdefault(left, right) != right:
                raise ValueError(f"{label} violates a declared functional dependency")
        yield row


def seed_sql(tables: list[dict], rows: dict[str, list[dict]]) -> str:
    """Render validated data in parent-first order, or fail without issuing SQL."""
    ordered = topological(tables)
    if type(rows) is not dict or rows.keys() != {t["name"] for t in ordered}:
        raise ValueError("Sample data must contain exactly the declared tables")
    statements = []
    keys = {}
    for table in ordered:
        name = table["name"]
        fields = [c["name"] for c in table["columns"]]
        quoted = ", ".join(f'"{field}"' for field in fields)
        values = [
            "  (" + ", ".join(_literal(row[col]) for col in fields) + ")"
            for row in _validate_rows(table, rows[name], keys)
        ]
        statements.append(f'INSERT INTO "{name}" ({quoted}) VALUES\n' + ",\n".join(values) + ";")
    return "\n\n".join(statements) + "\n"
