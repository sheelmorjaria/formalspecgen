# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Editable diagram, relational constraint and deterministic DDL controls."""
from copy import deepcopy

import pytest

from pipeline.db_schema import (
    MAX_DIAGRAM, TYPES, ddl, domain_puml, er_puml, parse_domain, topological, validate,
)


DOMAIN = """@startuml
class "line" {
  sku : integer <<PK3>>
  code : text <<PK2>>
  shop : bigint <<PK1>>
  price : numeric
  description : text?
  ' fd sku -> price, description
}
class "order" {
  id : text <<PK2>>
  shop : bigint <<PK1>>
  placed : timestamptz
  paid : boolean
  expected : date?
}
"line" --> "order" : shop, code references shop, id
@enduml
"""


def test_composite_key_order_round_trip_and_dependency_edit():
    tables = parse_domain(DOMAIN)
    assert domain_puml(tables) == DOMAIN
    assert tables[0]["pk"] == ["shop", "code", "sku"]
    assert tables[0]["fks"] == [{
        "columns": ["shop", "code"], "table": "order", "references": ["shop", "id"]}]
    assert tables[0]["fds"] == [{"left": ["sku"], "right": ["price", "description"]}]
    assert {c["type"] for t in tables for c in t["columns"]} == set(TYPES)
    edited = parse_domain(DOMAIN.replace("fd sku", "fd sku, shop").replace("text?", "text"))
    assert edited[0]["fds"][0]["left"] == ["sku", "shop"]
    assert not edited[0]["columns"][-1]["nullable"]
    assert parse_domain(domain_puml(edited)) == edited
    assert tables[0]["columns"][-1]["nullable"]
    validate(tables)[0]["pk"].clear()
    assert tables[0]["pk"]


def test_ddl_quotes_reserved_words_and_creates_the_parent_first():
    tables = parse_domain(DOMAIN)
    assert [table["name"] for table in topological(tables)] == ["order", "line"]
    assert ddl(tables) == '''CREATE TABLE "order" (
    "id" text NOT NULL,
    "shop" bigint NOT NULL,
    "placed" timestamptz NOT NULL,
    "paid" boolean NOT NULL,
    "expected" date,
    CONSTRAINT "_pk_order" PRIMARY KEY ("shop", "id")
);

CREATE TABLE "line" (
    "sku" integer NOT NULL,
    "code" text NOT NULL,
    "shop" bigint NOT NULL,
    "price" numeric NOT NULL,
    "description" text,
    CONSTRAINT "_pk_line" PRIMARY KEY ("shop", "code", "sku"),
    FOREIGN KEY ("shop", "code") REFERENCES "order" ("shop", "id")
);
'''
    assert domain_puml(tables) == DOMAIN


def test_er_cardinalities_and_keys():
    tables = parse_domain(DOMAIN)
    diagram = er_puml(tables)
    assert 'entity "line" {' in diagram
    assert '* shop : bigint <<PK>> <<FK>>' in diagram
    assert '"line" }o--|| "order" : shop, code references shop, id' in diagram
    tables[0]["pk"] = ["shop", "code"]
    assert '"line" |o--|| "order"' in er_puml(tables)
    tables[0]["pk"] = ["sku"]
    tables[0]["columns"][1]["nullable"] = True
    assert '"line" }o--o| "order"' in er_puml(tables)


def test_decomposed_schemas_can_exceed_input_table_limit():
    prototype = parse_domain(DOMAIN)[1]
    tables = [dict(deepcopy(prototype), name=f"order_{i}") for i in range(13)]
    assert ddl(tables).count("CREATE TABLE") == 13
    with pytest.raises(ValueError, match="Tables"):
        validate(tables)


@pytest.mark.parametrize("before,after,error", [
    ("@startuml", "", "Expected"),
    ("@enduml", "!include local\n@enduml", "Unsupported"),
    ("@enduml", "!includeurl https://example.com/\n@enduml", "Unsupported"),
    ("@enduml", "x" * 2049 + "\n@enduml", "too long"),
    ('class "line"', 'class "líné"', "ASCII"),
    ('class "order"', 'class "line"', "Duplicate class"),
    ('class "order"', 'class "pg_class"', "catalog prefix"),
    ('"line" -->', '"unknown" -->', "Declare"),
    ('"order" :', '"missing" :', "Unknown referenced"),
    ("<<PK3>>", "<<PK4>>", "without gaps"),
    ("<<PK3>>", "<<PK2>>", "Duplicate primary"),
    ("<<PK3>>", "<<PK10000000000>>", "Unsupported"),
    ("numeric", "numeric DEFAULT 9", "Unsupported"),
    ("numeric", "jsonb", "Invalid scalar"),
    ("price : numeric", "price : numeric\n  price : text", "Duplicate"),
    ("price : numeric", "ctid : numeric", "reserved"),
    ("text <<PK2>>", "text? <<PK2>>", "primary key"),
    ("shop, code references shop, id", "shop references shop", "full ordered"),
    ("references shop, id", "references id, shop", "full ordered"),
    ("code : text", "code : integer", "type mismatch"),
    ("fd sku", "fd description", "cannot be nullable"),
    ("fd sku", "fd bogus", "distinct existing"),
    ("fd sku", "fd sku, sku", "distinct existing"),
    ("fd sku", "fd sku, price", "Trivial"),
    ("' fd sku", "' fd sku -> price\n  ' fd sku", "duplicate dependency"),
    ("sku -> price", "sku, price -> price", "Trivial"),
])
def test_malformed_domain_edits_are_rejected(before, after, error):
    with pytest.raises(ValueError, match=error):
        parse_domain(DOMAIN.replace(before, after))


@pytest.mark.parametrize("source", [
    None, [], "", " " * (MAX_DIAGRAM + 1), '@startuml\nclass "unfinished" {\n@enduml',
])
def test_missing_or_unbounded_diagrams(source):
    with pytest.raises(ValueError):
        parse_domain(source)


@pytest.mark.parametrize("bad", [
    {}, [], [False], [{}], "invalid", [None], [0] * 13,
])
def test_malformed_external_schema(bad):
    with pytest.raises(ValueError):
        validate(bad)


@pytest.mark.parametrize("name", [
    None, [], "", "foo__bar", "a" * 49, "wrong-case", "_id", "Foo",
    'x"); DROP TABLE "orders"; --', "!include /etc/passwd", "a\nb",
])
def test_unsafe_names_never_reach_renderers(name):
    tables = parse_domain(DOMAIN)
    tables[0]["name"] = name
    for renderer in (domain_puml, er_puml, ddl):
        with pytest.raises(ValueError, match="snake_case"):
            renderer(tables)


def test_duplicate_tables_bad_constraints_and_cycles():
    child, parent = parse_domain(DOMAIN)
    with pytest.raises(ValueError, match="Duplicate table"):
        validate([parent, parent])
    child["fks"] *= 2
    with pytest.raises(ValueError, match="Duplicate foreign key"):
        validate([child, parent])
    parent["fks"].append({"table": "order", "columns": ["shop", "id"],
                          "references": ["shop", "id"]})
    with pytest.raises(ValueError, match="Cyclic"):
        ddl([parent])
    parent["fks"][0]["table"] = "other"
    other = dict(deepcopy(parent), name="other")
    other["fks"][0]["table"] = "order"
    with pytest.raises(ValueError, match="Cyclic"):
        topological([other, parent])


@pytest.mark.parametrize("invalid", [
    {"nullable": 0}, {"nullable": "yes"}, {"type": ["text"]}, {"type": "int); SELECT 1"},
    {"type": None}, {"default": "random()"}, {"name": "xmin"},
])
def test_no_implicit_coercion_or_sql_in_columns(invalid):
    tables = parse_domain(DOMAIN)
    tables[0]["columns"][0].update(invalid)
    with pytest.raises(ValueError):
        ddl(tables)
