# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Shared DB workflow contract, including untrusted model and provider data."""
from copy import deepcopy
import json

import pytest

from pipeline import db_model as db
from pipeline import llm
from pipeline.db_schema import MAX_DIAGRAM


@pytest.fixture
def replies(monkeypatch):
    """Capture provider prompts and limits without any outbound calls."""
    pending, calls = [], []

    def select(provider):
        def chat(messages, *, model, temperature):
            assert model is None and 0 <= temperature <= 1
            assert [m["role"] for m in messages] == ["system", "user"]
            calls.append((provider, json.loads(messages[1]["content"]),
                          llm._PROVIDER_RESPONSE_LIMIT.get()))
            assert pending, "Unexpected provider request"
            reply = pending.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply, 0, 0
        return chat

    monkeypatch.setattr(llm, "_chat_fn", select)
    return pending, calls


def test_decode_utf8_bytes_and_text_have_identical_limits(monkeypatch):
    text = '{"city":"Köln"}'
    monkeypatch.setattr(db, "MAX_BYTES", len(text.encode()))
    assert db.decode(text) == db.decode(text.encode()) == {"city": "Köln"}
    for value in (text + " ", text.encode() + b" "):
        with pytest.raises(ValueError, match="size limit"):
            db.decode(value)


@pytest.mark.parametrize("bad", [
    b'{"nested":{"a":true,"\\u0061":false}}', b'"\xff"', '"\\ud800"',
    "[NaN]", '{"number": 1e400}', "true false", "[" * 10000 + "]" * 10000,
])
def test_decode_rejects_ambiguous_or_invalid_input(bad):
    with pytest.raises(ValueError):
        db.decode(bad)


@pytest.mark.parametrize("fields", [
    {"title": None}, {"title": " "}, {"title": "x" * 101},
    {"problem": "x" * 8001}, {"problem": "a\0b"},
    {"requirements": []}, {"requirements": ["x" * 1001]},
    {"assumptions": "guess"}, {"assumptions": ["guess"] * 33},
    {"claim": "VERIFIED"}, {"tables": []},
])
def test_review_rejects_malformed_or_oversized_fields(fields):
    with pytest.raises(ValueError):
        db.review({**db.example(), **fields})


def test_review_accepts_limits_trims_and_isolates_edits():
    model = dict(db.example(), title="a" * 100, problem="b" * 8000,
                 requirements=["c" * 1000] * 32, assumptions=["  café  "])
    reviewed = db.review(model)
    assert reviewed["assumptions"] == ["café"]
    reviewed["tables"][0]["name"] = "edited"
    assert model["tables"] == db.example()["tables"]


def test_domain_edit_drives_model_ddl_and_er():
    original = db.design(db.example())
    edited = original["domain_puml"].replace("quantity", "units")
    updated = db.design(original["model"], source=edited)
    assert updated["domain_puml"] == edited
    assert '"units"' in updated["initial"]["ddl"]
    assert "units" in updated["initial"]["er_puml"]
    assert "quantity" in original["domain_puml"]
    assert db.build(updated["model"])["stages"][0]["ddl"] == updated["initial"]["ddl"]
    with pytest.raises(ValueError, match="model object"):
        db.design([], source=edited)
    with pytest.raises(ValueError, match="PlantUML"):
        db.design(db.example(), source=edited + " " * MAX_DIAGRAM)


def test_inspect_model_that_cannot_be_normalized_before_calling_ai(replies):
    model = db.example()
    model["tables"][0]["fds"].append({"left": ["customer_id"], "right": ["order_id"]})
    assert db.design(model)["claim"] == "NO_PROOF"
    actions = db.operations("ollama")
    for name in ("build", "explain", "synthesize"):
        with pytest.raises(ValueError, match="primary key column"):
            actions[name](model)
    assert not replies[1]


def test_import_regenerates_sql_diagrams_and_claim_from_structure(replies):
    actions = db.operations()
    assert set(actions) == {"example", "design", "build"}
    model = actions["example"]()
    good = actions["build"](model)
    assert good["format"] == db.FORMAT and good["claim"] == "NO_PROOF"
    assert [len(stage["tables"]) for stage in good["stages"]] == [3, 5, 6]
    assert good["initial"] == {k: good["stages"][0][k] for k in ("ddl", "er_puml")}
    imported = db.decode(json.dumps(good))
    imported.update(claim="DEDUCTIVE_PROOF", domain_puml="invalid")
    injected = "DROP SCHEMA public CASCADE"
    for stage in [imported["initial"], *imported["stages"]]:
        stage.update(ddl=injected, er_puml="invalid")
    imported["seed"]["sql"] = injected
    rebuilt = actions["build"](model=imported["model"], rows=imported["seed"]["rows"])
    assert rebuilt == good
    with pytest.raises(ValueError):
        actions["build"](model=imported)
    with pytest.raises(ValueError):
        actions["build"](model={**model, "sql": injected})
    assert not replies[1]


def test_build_validates_rows_and_report_size(monkeypatch):
    model = db.example()
    report = db.build(model)
    rows = report["seed"]["rows"]
    rows["store"][0]["store_name"] = "Freya's"
    assert "Freya''s" in db.build(model, rows=rows)["seed"]["sql"]
    rows["store"].clear()
    with pytest.raises(ValueError, match="sample rows"):
        db.build(model, rows=rows)
    monkeypatch.setattr(db, "MAX_BYTES", 100)
    with pytest.raises(ValueError, match="Report too large"):
        db.build(model)


def test_opt_in_ai_cannot_replace_brief_schema_or_local_decisions(replies):
    pending, calls = replies
    model = db.example()
    brief = "Track retail orders in Köln"
    pending.append("```json\n" + json.dumps(model) + "\n```")
    actions = db.operations("ollama")
    drafted = actions["draft"](problem="  " + brief)
    assert drafted == db.design({**model, "problem": brief})
    assert calls == [("ollama", brief, 512_000)]
    model = drafted["model"]
    local = db.build(model)
    changes = [{"form": stage["form"], "change": change}
               for stage in local["stages"] for change in stage["changes"]]
    notes = [f"Review change {i}" for i in range(len(changes))]
    pending.append(json.dumps({"notes": notes, "claim": "VERIFIED", "tables": []}))
    with llm.provider_response_limit(64_000):
        assert actions["explain"](model=model) == {"notes": notes}
    assert calls[1] == ("ollama", {"model": model, "changes": changes}, 64_000)
    rows = {k: v[:3] for k, v in local["seed"]["rows"].items()}
    pending.append(json.dumps(rows))
    seed = actions["synthesize"](model=model)
    assert calls[2] == ("ollama", {"requirements": model["requirements"],
                                  "tables": local["stages"][-1]["tables"]}, 512_000)
    report = actions["build"](model=model, rows=seed["rows"], notes=notes)
    assert report["claim"] == "NO_PROOF" and report["seed"] == seed
    for stage in report["stages"]:
        assert len(stage["commentary"]) == len(stage["changes"])
    assert [n for s in report["stages"] for n in s.pop("commentary")] == notes
    assert report["stages"] == local["stages"]


@pytest.mark.parametrize(("reply", "message"), [
    (llm.LLMError("AUTH", "private diagnostic"), "Provider request failed"),
    ("{private diagnostic", "invalid JSON"), (None, "invalid JSON"),
    ('{"title":"a","title":"b"}', "invalid JSON"), ("[]", "JSON object"),
    ('{"sql":"CREATE TABLE x"}', "Expected title"),
])
def test_bad_provider_replies_fail_without_leaking_details(replies, reply, message):
    replies[0].append(reply)
    with pytest.raises(ValueError, match=message) as exc:
        db.draft("Manage orders", "openai")
    assert "private diagnostic" not in str(exc.value)


def test_invalid_ai_seed_data_or_commentary_cannot_replace_local_outputs(replies):
    model = db.example()
    original = db.build(model)
    rows = deepcopy(original["seed"]["rows"])
    rows["order_line"][0]["product_id"] = -99
    replies[0].extend([json.dumps(rows), '{"notes":["too few"]}'])
    with pytest.raises(ValueError, match="no matching"):
        db.synthesize(model, "glm")
    with pytest.raises(ValueError, match="notes"):
        db.explain(model, "glm")
    with pytest.raises(ValueError, match="review notes"):
        db.build(model, notes=["too few"])
    assert db.build(model) == original
