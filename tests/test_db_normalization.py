# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Controls for the bounded relational decomposition."""
from copy import deepcopy
from itertools import combinations

import pytest

from pipeline.db_normalization import normalize


def relation(name, pk, others="", fds=(), fks=()):
    columns = (pk + " " + others).split()
    return {
        "name": name,
        "columns": [{"name": c, "type": "integer", "nullable": False} for c in columns],
        "pk": pk.split(), "fks": list(fks),
        "fds": [{"left": lhs.split(), "right": rhs.split()} for lhs, rhs in fds],
    }


def fk(source, target, refs):
    return {"columns": source.split(), "table": target, "references": refs.split()}


def names(table):
    return [c["name"] for c in table["columns"]]


def test_partial_and_transitive_dependencies_move_their_foreign_keys():
    store = fk("store_id", "store", "id")
    category = fk("category_id", "category", "id")
    orders = relation(
        "order_line", "order_id product_id",
        "store_id customer_id ordered_on customer_name product_name category_id quantity",
        [("order_id", "store_id customer_id ordered_on"), ("customer_id", "customer_name"),
         ("product_id", "product_name category_id")], [store, category],
    )
    orders["columns"][4]["type"] = "date"
    orders["columns"][5].update(type="text", nullable=True)
    original = [orders, relation("store", "id"), relation("category", "id")]
    before = deepcopy(original)
    stages = normalize(original)
    assert [s["form"] for s in stages] == ["1NF", "2NF", "3NF"]
    first, second, third = stages
    assert first["tables"] == original == before
    assert "atomic" in first["changes"][0]
    assert len(second["changes"]) == 2 and len(third["changes"]) == 1
    assert "customer_id -> customer_name" in third["changes"][0]
    partial = {t["name"]: t for t in second["tables"]}
    assert "customer_name" in names(partial["order_line_by_order_id"])
    assert len(partial) == 5
    final = {t["name"]: t for t in third["tables"]}
    assert len(final) == 6
    assert names(final["order_line"]) == ["order_id", "product_id", "quantity"]
    assert final["order_line"]["fks"] == [
        fk("order_id", "order_line_by_order_id", "order_id"),
        fk("product_id", "order_line_by_product_id", "product_id"),
    ]
    order = final["order_line_by_order_id"]
    assert names(order) == ["order_id", "store_id", "customer_id", "ordered_on"]
    assert order["columns"][-1]["type"] == "date"
    assert order["fks"] == [store, fk("customer_id", "order_line_by_customer_id", "customer_id")]
    assert final["order_line_by_product_id"]["fks"] == [category]
    customer = final["order_line_by_customer_id"]
    assert customer["pk"] == ["customer_id"]
    assert names(customer) == ["customer_id", "customer_name"]
    assert customer["columns"][1] == orders["columns"][5]
    customer["columns"][1]["name"] = "edited"
    assert normalize(original)[:2] == stages[:2]
    assert original == before


def test_already_normal_and_deterministic():
    base = relation("item", "a b", "c d", [("b a", "c"), ("b a c", "d")])
    snapshots = normalize([base])
    assert all(s["tables"] == [base] and s["changes"] for s in snapshots)
    assert snapshots == normalize([base])


def test_composite_determinants_keep_column_order_and_disambiguate_names():
    base = relation("entry", "a b c", "label", [("b a", "label")])
    occupied = relation("entry_by_a_b", "id")
    final = normalize([base, occupied])[2]["tables"]
    assert final[2]["name"] == "entry_by_a_b_2"
    assert final[2]["pk"] == ["a", "b"]
    assert final[0]["fks"] == [fk("a b", "entry_by_a_b_2", "a b")]


def test_long_identifiers_fit_and_collisions_are_stable():
    shared = "d" * 32
    a, b = shared + "_a", shared + "_b"
    table = relation("t" * 48, a + " " + b, "x y", [(a, "x"), (b, "y")])
    targets = [t["name"] for t in normalize([table])[2]["tables"]]
    assert len(set(targets)) == 3 and max(map(len, targets)) <= 48


@pytest.mark.parametrize(("tables", "reason"), [
    ([], "1 to 12"),
    ([relation("r", "id", " ".join("a" + str(i) for i in range(16)))], "columns"),
    ([relation("r", "id", "a b", [("a", "b")] * 17)], "dependencies"),
    ([relation("r", "id", "a", [("a", "id")])], "primary key column"),
    ([relation("r", "id", "a b", [("a", "b"), ("b", "a")])], "alternate"),
    ([relation("r", "a b", "x", [("a", "x"), ("b", "x")])], "lose a dependency"),
    ([relation("r", "a b", "c", [("a", "c")], [fk("b c", "s", "x y")]),
      relation("s", "x y")], "break a foreign key"),
])
def test_unsupported_inputs_fail_without_metadata_loss(tables, reason):
    before = deepcopy(tables)
    with pytest.raises(ValueError, match=reason):
        normalize(tables)
    assert tables == before


def test_limit_output_relations():
    tables = [
        relation("r" + str(i), "a b c d", "p q r s",
                 [("a", "p"), ("b", "q"), ("c", "r"), ("d", "s")])
        for i in range(10)
    ]
    with pytest.raises(ValueError, match="48 tables"):
        normalize(tables)


def subsets(items):
    for size in range(len(items) + 1):
        yield from combinations(items, size)


def derive(tables, start):
    """Independent bounded saturation using both keys and declared rules."""
    attributes = set(start)
    for _ in range(4):  # at most four attributes in this control
        for table in tables:
            if attributes.issuperset(table["pk"]):
                attributes.update(names(table))
            for fd in table["fds"]:
                if attributes.issuperset(fd["left"]):
                    attributes.update(fd["right"])
    return attributes


def test_small_models_preserve_all_implications_and_meet_each_form():
    rules = [(a, b) for a in "abcd" for b in "cd" if a != b]
    admitted = rejected = 0
    for fds in subsets(rules):
        base = [relation("r", "a b", "c d", fds)]
        try:
            _, second, third = normalize(base)
        except ValueError as exc:
            assert "alternate" in str(exc) or "lose a dependency" in str(exc)
            rejected += 1
            continue
        admitted += 1
        for stage in (second, third):
            for start in subsets("abcd"):
                assert derive(base, start) == derive(stage["tables"], start)
            for table in stage["tables"]:
                key = set(table["pk"])
                attrs = set(names(table))
                for start in subsets(names(table)):
                    x = set(start)
                    if x < key or (stage is third and not key <= x):
                        assert derive(base, x) & attrs == x
    assert admitted > 10 and rejected > 10
