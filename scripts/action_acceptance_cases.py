# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Pinned native-profile qualification fixtures, never reviewed business requirements."""

import copy
import json
from pathlib import Path
from pipeline.generation_workflows import encoded, sha256


def fixtures():
    root = Path(__file__).resolve().parents[1] / "examples/complete-actions"
    files = {
        name: (root / name).read_bytes()
        for name in ("catalogue.json", "table.json", "spec.json")
    }
    base = json.loads(files["spec.json"])

    def spec(name, value):
        files[name + ".json"] = encoded(value)

    restored = copy.deepcopy(base)
    restored["allowed"].append("StockRefusal")
    spec("restored", restored)
    table = json.loads(files["table.json"])
    outcomes = copy.deepcopy(table)
    outcomes["catalogue_sha256"] = None
    outcomes["actions"] += [
        {"id": "ACTION-stock-refusal", "label": "Stock refusal", "kind": "outcome"},
        {
            "id": "ACTION-auth-refusal",
            "label": "Authorization refusal",
            "kind": "outcome",
        },
    ]
    for row in outcomes["rules"]:
        row["requirements"] = []
    outcomes["rules"][0]["actions"] = ["ACTION-stock-refusal"]
    outcomes["rules"][2]["actions"] = ["ACTION-auth-refusal"]
    empty = copy.deepcopy(table)
    empty["admissibility"] = [{"field": "reason", "operator": "lt", "value": 0}]
    overlap = copy.deepcopy(table)
    row = copy.deepcopy(overlap["rules"][0])
    row["id"] = "RULE-duplicate"
    overlap["rules"].append(row)
    bounds = copy.deepcopy(table)
    bounds["variables"][0]["maximum"] = 15
    bounds["variables"] += [
        {"name": "extra" + str(i), "kind": "bool"} for i in range(5)
    ]
    for name, value in [
        ("outcomes", outcomes),
        ("empty", empty),
        ("overlap", overlap),
        ("bounds", bounds),
    ]:
        raw = encoded(value)
        files[name + "-table.json"] = raw
        cfg = copy.deepcopy(base)
        cfg["table"] = {"path": name + "-table.json", "sha256": sha256(raw)}
        if name == "outcomes":
            cfg["catalogue"] = None
        spec(name, cfg)
    stale = copy.deepcopy(base)
    stale["table"]["sha256"] = "0" * 64
    spec("stale", stale)
    unsafe = copy.deepcopy(base)
    unsafe["table"]["path"] = "../outside.json"
    spec("unsafe", unsafe)
    invalid = copy.deepcopy(base)
    invalid["schema_version"] = "unsupported"
    spec("invalid", invalid)
    cases = []
    for name, source, finding in [
        ("hidden", "spec.json", "INFORMATION_LOSS"),
        ("restored", "restored.json", "PRESERVED"),
        ("outcomes", "outcomes.json", "INFORMATION_LOSS"),
        ("empty", "empty.json", "NO_CASES"),
    ]:
        cases.append(
            {
                "name": name,
                "arguments": {
                    "operation": "check-actions",
                    "source": source,
                    "publish": True,
                    "expected_input_sha256": sha256(files[source]),
                },
                "status": "NO_CASES"
                if name == "empty"
                else "ACTION_PROJECTION_ANALYSED",
                "satisfied": name != "empty",
                "finding": finding,
            }
        )
    for name, source, publish, code in [
        ("stale", "stale.json", True, "INVALID_REQUEST"),
        ("overlap", "overlap.json", True, "INVALID_REQUEST"),
        ("unsafe", "unsafe.json", True, "PATH_OUTSIDE_WORKSPACE"),
        ("missing-publication", "spec.json", False, "INVALID_REQUEST"),
        ("invalid", "invalid.json", True, "INVALID_REQUEST"),
        ("bounds", "bounds.json", True, "INVALID_REQUEST"),
    ]:
        cases.append(
            {
                "name": name,
                "arguments": {
                    "operation": "check-actions",
                    "source": source,
                    "publish": publish,
                    "expected_input_sha256": sha256(files[source]),
                },
                "status": "GENERATION_FAILED",
                "satisfied": False,
                "code": code,
            }
        )
    return files, cases
