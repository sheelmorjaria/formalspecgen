# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Bounded decomposition for validated PostgreSQL models.

Each relation must have a single candidate key and non-null determinants.
The model author supplies atomic attributes and a complete FD specification.
With the primary key as the sole candidate key, any partial dependency must
start with an explicit rule on a proper subset of that key. Once those are
gone, any nontrivial FD lacking the full key on the left violates 3NF.

For a chosen determinant D, split off its whole closure as D's relation.
The intersection is exactly D, which is a key of the new relation, giving
a lossless join under the supplied dependencies. Check preservation after
each split. We only accept projections where the restricted rules plus
the two keys preserve the original FD set. No claim about live data is made.
"""
from __future__ import annotations

from collections.abc import Set
from copy import deepcopy

from .db_schema import validate


def _names(table: dict) -> set[str]:
    return {column["name"] for column in table["columns"]}


def _rules(table: dict) -> list[tuple[set[str], set[str]]]:
    return [(set(table["pk"]), _names(table))] + [
        (set(fd["left"]), set(fd["right"])) for fd in table["fds"]
    ]


def _closure(columns: list[str], rules: list[tuple[set[str], set[str]]]) -> set[str]:
    known = set(columns)
    while True:
        size = len(known)
        for left, right in rules:
            if left <= known:
                known.update(right)
        if len(known) == size:
            return known


def _check_key(table: dict) -> None:
    # If an FD derives any missing part of K, adding the rest of K gives
    # a distinct superkey lacking that attribute. K is nonminimal or not unique.
    key = set(table["pk"])
    for left, right in _rules(table):
        if (right - left) & key:
            raise ValueError(
                f"{table['name']} has a dependency deriving a primary key column. "
                "Review alternate or nonminimal keys manually."
            )


def _determinant(table: dict, form: str) -> list[str] | None:
    key = set(table["pk"])
    order = [column["name"] for column in table["columns"]]
    choices = []
    for fd in table["fds"]:
        left = set(fd["left"])
        violation = left < key if form == "2NF" else not key <= left
        if violation:
            choices.append([name for name in order if name in left])
    return min(choices, key=lambda names: (len(names), names), default=None)


def _project(table: dict, names: set[str], name: str, key: list[str]) -> dict:
    fds = []
    for fd in table["fds"]:
        rhs = [col for col in fd["right"] if col in names]
        if rhs and set(fd["left"]) <= names:
            fds.append({"left": fd["left"], "right": rhs})
    return {
        "name": name,
        "columns": [col for col in table["columns"] if col["name"] in names],
        "pk": key,
        "fds": fds,
        "fks": [fk for fk in table["fks"] if set(fk["columns"]) <= names],
    }


def _new_name(root: str, determinant: list[str], used: Set[str]) -> str:
    suffix = "_by_" + "_".join(determinant)[:32].rstrip("_")
    stem = root[:48 - len(suffix)].rstrip("_") + suffix
    name = stem
    number = 2
    while name in used:
        extra = f"_{number}"
        name = stem[:48 - len(extra)].rstrip("_") + extra
        number += 1
    return name


def _split(table: dict, key: list[str], name: str, form: str) -> tuple[dict, dict, str]:
    extracted = _closure(key, _rules(table))
    moved = extracted - set(key)
    retained = _names(table) - moved
    for fk in table["fks"]:
        source = set(fk["columns"])
        if not (source <= retained or source <= extracted):
            raise ValueError(
                f"Splitting {table['name']} on {', '.join(key)} would break "
                f"a foreign key to {fk['table']}. Review this relationship manually."
            )

    parent = _project(table, retained, table["name"], table["pk"])
    child = _project(table, extracted, name, key)
    _check_key(child)
    parent["fks"].append({"columns": key, "table": name, "references": key})
    projected = _rules(parent) + _rules(child)
    for fd in table["fds"]:
        if not set(fd["right"]) <= _closure(fd["left"], projected):
            raise ValueError(
                f"Splitting {table['name']} would lose a dependency "
                f"({', '.join(fd['left'])} -> {', '.join(fd['right'])}). "
                "Review overlapping dependencies manually."
            )

    reason = ("Only part of the composite primary key determines these values."
              if form == "2NF" else
              "A non-key determinant allows the same values to repeat across rows.")
    explanation = (
        f"In {table['name']}, {', '.join(key)} -> {', '.join(sorted(moved))}. "
        f"{reason} Store them once in {name} and link {table['name']} "
        "to it by foreign key."
    )
    return parent, child, explanation


def normalize(tables: list[dict]) -> list[dict]:
    """Produce independent 1NF, 2NF and 3NF snapshots of validated tables."""
    current = validate(tables)
    for table in current:
        _check_key(table)
    roots = {table["name"]: table["name"] for table in current}
    stages = [{
        "form": "1NF",
        "tables": deepcopy(current),
        "changes": [
            "Keep the declared scalar columns and primary keys. Assume one atomic "
            "value per field, no repeating groups and complete declared dependencies."
        ],
    }]
    for form, unchanged in (
        ("2NF", "No non-key column depends on only part of the primary key."),
        ("3NF", "Every declared nontrivial dependency has a superkey on its left."),
    ):
        changes = []
        index = 0
        while index < len(current):
            table = current[index]
            key = _determinant(table, form)
            if key is None:
                index += 1
                continue
            if len(current) >= 48:
                raise ValueError("Normalization would exceed 48 tables.")
            root = roots[table["name"]]
            name = _new_name(root, key, roots.keys())
            current[index], child, change = _split(table, key, name, form)
            current.append(child)
            roots[name] = root
            changes.append(change)
        stages.append({"form": form, "tables": deepcopy(current),
                       "changes": changes or [unchanged]})
    return stages
