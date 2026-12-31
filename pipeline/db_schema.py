# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""A bounded relational model, a round-trippable PlantUML subset and PG DDL.

Diagram edits are parsed locally. No PlantUML directives, SQL fragments or
provider-supplied display strings pass through to either output format.
"""
from __future__ import annotations

import re
from copy import deepcopy

TYPES = ("integer", "bigint", "numeric", "text", "date", "boolean", "timestamptz")
MAX_TABLES = 12
MAX_COLUMNS = 16
MAX_DIAGRAM = 512 * 1024
_SYSTEM_COLUMNS = {"tableoid", "xmin", "xmax", "cmin", "cmax", "ctid"}
_NAME = re.compile(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)*")


def _record(value, keys: set[str], label: str):
    if type(value) is not dict or value.keys() != keys:
        raise ValueError(f"{label} must contain exactly {', '.join(sorted(keys))}")


def _items(value, label: str, minimum: int = 1, maximum: int = MAX_COLUMNS):
    if type(value) is not list or not minimum <= len(value) <= maximum:
        raise ValueError(f"{label} must be a list of {minimum} to {maximum} items")
    return value


def _name(name) -> str:
    if type(name) is not str or len(name) > 48 or not _NAME.fullmatch(name):
        raise ValueError("Use lowercase snake_case identifiers of 1 to 48 characters")
    return name


def _names(value, label: str, columns: dict) -> list[str]:
    names = [_name(name) for name in _items(value, label)]
    if len(set(names)) != len(names) or not set(names) <= columns.keys():
        raise ValueError(f"{label} must use distinct existing columns")
    return names


def _validate_fields(table: dict) -> dict:
    name = table["name"]
    columns = {}
    for col in _items(table["columns"], f"{name} columns"):
        _record(col, {"name", "type", "nullable"}, "Column")
        field = _name(col["name"])
        if field in columns or field in _SYSTEM_COLUMNS:
            raise ValueError(f"Duplicate or reserved PostgreSQL field {name}.{field}")
        if type(col["nullable"]) is not bool or col["type"] not in TYPES:
            raise ValueError(f"Invalid scalar type or nullable flag on {name}.{field}")
        columns[field] = col
    pk = _names(table["pk"], f"{name} primary key", columns)
    if any(columns[key]["nullable"] for key in pk):
        raise ValueError(f"{name} primary key cannot be nullable")
    dependencies = set()
    for fd in _items(table["fds"], f"{name} dependencies", 0):
        _record(fd, {"left", "right"}, "Dependency")
        left = frozenset(_names(fd["left"], f"{name} determinant", columns))
        right = _names(fd["right"], f"{name} dependent", columns)
        if any(columns[key]["nullable"] for key in left):
            raise ValueError(f"{name} determinants cannot be nullable")
        for field in right:
            if field in left or (left, field) in dependencies:
                raise ValueError(f"Trivial or duplicate dependency in {name}")
            dependencies.add((left, field))
    return columns


def _checked_order(tables, *, generated: bool) -> list[dict]:
    # Splitting relations can create extra tables and foreign keys. Total
    # column count in the original input bounds the number of relations.
    limit = MAX_TABLES * MAX_COLUMNS if generated else MAX_TABLES
    pending, columns = {}, {}
    for table in _items(tables, "Tables", 1, limit):
        _record(table, {"name", "columns", "pk", "fks", "fds"}, "Table")
        name = _name(table["name"])
        # Unqualified names resolve pg_catalog first, even when quoted.
        if name.startswith("pg_"):
            raise ValueError("Avoid the PostgreSQL catalog prefix pg_ in table names")
        if name in pending:
            raise ValueError(f"Duplicate table {name}")
        pending[name] = table
        columns[name] = _validate_fields(table)

    for name, table in pending.items():
        seen = set()
        for fk in _items(table["fks"], f"{name} foreign keys", 0, 32 if generated else 16):
            _record(fk, {"columns", "table", "references"}, "Foreign key")
            parent = _name(fk["table"])
            if parent not in pending:
                raise ValueError(f"Unknown referenced table {parent}")
            local = _names(fk["columns"], f"{name} foreign key", columns[name])
            refs = _names(fk["references"], f"{parent} reference", columns[parent])
            if refs != pending[parent]["pk"] or len(local) != len(refs):
                raise ValueError(f"Foreign key must match the full ordered primary key of {parent}")
            if any(columns[name][a]["type"] != columns[parent][b]["type"]
                   for a, b in zip(local, refs)):
                raise ValueError(f"Foreign key type mismatch between {name} and {parent}")
            key = (tuple(local), parent)
            if key in seen:
                raise ValueError(f"Duplicate foreign key in {name}")
            seen.add(key)

    ordered = []
    while pending:
        ready = [name for name, t in pending.items()
                 if all(fk["table"] not in pending for fk in t["fks"])]
        if not ready:
            raise ValueError("Cyclic or self-referencing foreign keys are unsupported")
        ordered.extend(pending.pop(name) for name in ready)
    return ordered


def validate(tables: list[dict]) -> list[dict]:
    """Check external input, retaining the author's table and field order."""
    _checked_order(tables, generated=False)
    return deepcopy(tables)


def topological(tables: list[dict]) -> list[dict]:
    """Check a possibly decomposed schema and put referenced tables first."""
    return _checked_order(tables, generated=True)


def _link(fk: dict) -> str:
    return ", ".join(fk["columns"]) + " references " + ", ".join(fk["references"])


def domain_puml(tables: list[dict]) -> str:
    """Encode key order on fields and functional dependencies in comments."""
    lines, relationships = ["@startuml"], []
    for table in validate(tables):
        name, pk = table["name"], table["pk"]
        lines.append(f'class "{name}" {{')
        for column in table["columns"]:
            field = column["name"]
            marker = f" <<PK{pk.index(field) + 1}>>" if field in pk else ""
            optional = "?" if column["nullable"] else ""
            lines.append(f'  {field} : {column["type"]}{optional}{marker}')
        for fd in table["fds"]:
            lines.append("  ' fd " + ", ".join(fd["left"]) + " -> " + ", ".join(fd["right"]))
        lines.append("}")
        for fk in table["fks"]:
            relationships.append(f'"{name}" --> "{fk["table"]}" : {_link(fk)}')
    return "\n".join([*lines, *relationships, "@enduml", ""])


_LIST = r"([a-z0-9_]+(?:\s*,\s*[a-z0-9_]+)*)"
_CLASS = re.compile(r'class\s+"([a-z0-9_]+)"\s*\{')
_FIELD = re.compile(r"([a-z0-9_]+)\s*:\s*([a-z0-9]+)(\??)(?:\s+<<PK([1-9][0-9]?)>>)?")
_FD = re.compile(r"'\s*fd\s+" + _LIST + r"\s*->\s*" + _LIST)
_FK = re.compile(r'"([a-z0-9_]+)"\s*-->\s*"([a-z0-9_]+)"\s*:\s*'
                 + _LIST + r"\s+references\s+" + _LIST)


def _split(text: str) -> list[str]:
    return [field.strip() for field in text.split(",")]


def parse_domain(source: str) -> list[dict]:
    """Accept just the syntax emitted by domain_puml, never evaluate PlantUML."""
    if type(source) is not str or len(source) > MAX_DIAGRAM or not source.isascii():
        raise ValueError("Expected ASCII PlantUML up to 512 KiB")
    lines = [(index, line.strip()) for index, line in enumerate(source.splitlines(), 1)
             if line.strip()]
    if not lines or lines[0][1] != "@startuml" or lines[-1][1] != "@enduml":
        raise ValueError("Expected @startuml and @enduml around the domain diagram")
    tables, table = {}, None
    for number, line in lines[1:-1]:
        if len(line) > 2048:
            raise ValueError(f"Diagram line {number} is too long")
        if table is None:
            if match := _CLASS.fullmatch(line):
                name = match[1]
                if name in tables:
                    raise ValueError(f"Duplicate class at line {number}")
                table = {"name": name, "columns": [], "pk": [], "fks": [], "fds": []}
                tables[name] = table
                keys = {}
                continue
            if match := _FK.fullmatch(line):
                child, parent, local, refs = match.groups()
                if child not in tables:
                    raise ValueError(f"Declare {child} before its foreign key at line {number}")
                tables[child]["fks"].append({"columns": _split(local), "table": parent,
                                             "references": _split(refs)})
                continue
        elif line == "}":
            if sorted(keys) != list(range(1, len(keys) + 1)):
                raise ValueError(f"Number primary keys from 1 without gaps near line {number}")
            table["pk"] = [keys[index] for index in sorted(keys)]
            table = None
            continue
        elif match := _FIELD.fullmatch(line):
            name, kind, nullable, pk = match.groups()
            table["columns"].append({"name": name, "type": kind, "nullable": bool(nullable)})
            if pk:
                if int(pk) in keys:
                    raise ValueError(f"Duplicate primary key position at line {number}")
                keys[int(pk)] = name
            continue
        elif match := _FD.fullmatch(line):
            table["fds"].append({"left": _split(match[1]), "right": _split(match[2])})
            continue
        raise ValueError(f"Unsupported domain syntax at line {number}")
    if table is not None:
        raise ValueError("Unclosed class in domain diagram")
    return validate(list(tables.values()))


def er_puml(tables: list[dict]) -> str:
    """PlantUML information engineering notation with FK participation."""
    topological(tables)
    lines, relationships = ["@startuml", "hide circle"], []
    for table in tables:
        name, pk = table["name"], table["pk"]
        fields = {column["name"]: column for column in table["columns"]}
        foreign = {key for fk in table["fks"] for key in fk["columns"]}
        lines.append(f'entity "{name}" {{')
        for key in [*pk, *(field for field in fields if field not in pk)]:
            column = fields[key]
            marks = (" <<PK>>" if key in pk else "") + (" <<FK>>" if key in foreign else "")
            prefix = "  " if column["nullable"] else "  * "
            lines.append(f'{prefix}{key} : {column["type"]}{marks}')
        lines.append("}")
        for fk in table["fks"]:
            # A local key containing the PK permits at most one child per parent.
            children = "|o" if set(pk) <= set(fk["columns"]) else "}o"
            parent = "o|" if any(fields[c]["nullable"] for c in fk["columns"]) else "||"
            relationships.append(f'"{name}" {children}--{parent} "{fk["table"]}" : {_link(fk)}')
    return "\n".join([*lines, *relationships, "@enduml", ""])


def _sql_names(fields: list[str]) -> str:
    return ", ".join(f'"{name}"' for name in fields)


def ddl(tables: list[dict]) -> str:
    """Render create-only PostgreSQL DDL with quoted, validated identifiers."""
    statements = []
    for table in topological(tables):
        name = table["name"]
        entries = [f'"{c["name"]}" {c["type"]}' + ("" if c["nullable"] else " NOT NULL")
                   for c in table["columns"]]
        # Keep auto-created PK indexes out of the user table namespace.
        entries.append(f'CONSTRAINT "_pk_{name}" PRIMARY KEY ({_sql_names(table["pk"])})')
        for fk in table["fks"]:
            entries.append(f'FOREIGN KEY ({_sql_names(fk["columns"])}) '
                           f'REFERENCES "{fk["table"]}" ({_sql_names(fk["references"])})')
        body = ",\n    ".join(entries)
        statements.append(f'CREATE TABLE "{name}" (\n    {body}\n);')
    return "\n\n".join(statements) + "\n"
