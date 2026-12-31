# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""First-class deterministic relational design, separate from behavioural V2 domains."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import re

from . import db_model
from .db_schema import ddl, er_puml
from .generation_workflows import capture_source, check_path, effects, finish_generation
from .workflow_contracts import WorkflowContext

OPERATIONS = ("example", "design", "validate", "normalize", "generate-schema", "generate-tests", "build")


@dataclass(frozen=True)
class DatabaseRequest:
    operation: str = "design"
    source: str | None = None
    publish: bool = False

    def __post_init__(self):
        if self.operation not in OPERATIONS:
            raise ValueError("unsupported database operation")
        if self.operation == "example":
            if self.source is not None:
                raise ValueError("example does not accept a source")
        else:
            check_path(self.source)
        self.required_effects()

    def required_effects(self):
        return effects(self.source, self.publish)

    def as_dict(self):
        return asdict(self)


def _bindings(items, tables):
    """Caller-declared associations, never authenticated review or semantic correspondence."""
    if not isinstance(items, list) or len(items) > 128:
        raise ValueError("requirement_bindings must be a list of at most 128 entries")
    fields = {t["name"]: {c["name"] for c in t["columns"]} for t in tables}
    seen = set()
    for item in items:
        if not isinstance(item, dict) or item.keys() != {"requirement_id", "table", "columns"}:
            raise ValueError("invalid requirement binding fields")
        rid, table, columns = item["requirement_id"], item["table"], item["columns"]
        if not isinstance(rid, str) or not re.fullmatch(r"REQ-[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", rid):
            raise ValueError("requirement identifiers must start with REQ-")
        if not isinstance(table, str) or table not in fields or not isinstance(columns, list) or not columns:
            raise ValueError("binding must reference a declared table and columns")
        if any(not isinstance(c, str) or c not in fields[table] for c in columns) or len(set(columns)) != len(columns):
            raise ValueError("binding columns must be distinct declared columns")
        key = (rid, table, tuple(columns))
        if key in seen:
            raise ValueError("duplicate requirement binding")
        seen.add(key)
    return items


def database_workflow(request: DatabaseRequest, context: WorkflowContext):
    for effect in request.required_effects():
        context.require(effect)
    bindings, content = [], None
    if request.operation == "example":
        model, identity = db_model.example(), None
    else:
        content, identity = capture_source(request.source, context)
        document = db_model.decode(content)
        if not isinstance(document, dict):
            raise ValueError("database source must be a JSON object")
        if "model" in document:
            if document.get("format") == db_model.FORMAT:
                # Imported scripts, claims, notes and seeds are not authoritative.
                model = document["model"]
            else:
                if document.keys() - {"model", "requirement_bindings"}:
                    raise ValueError("unknown relational envelope fields")
                model = document["model"]
            bindings = document.get("requirement_bindings", [])
        else:
            model = document
    model = db_model.review(model)
    bindings = _bindings(bindings, model["tables"])
    if request.operation == "example":
        payload = {"format": db_model.FORMAT, "model": model}
    elif request.operation in {"design", "validate"}:
        payload = db_model.design(model)
    elif request.operation == "generate-tests":
        from .database_test_generation import generate_constraint_tests
        payload = generate_constraint_tests(db_model.design(model), bindings)
    elif request.operation == "build":
        payload = db_model.build(model)
    else:
        # Normalization and DDL do not depend on synthetic data generation.
        stages = db_model._stages(model)
        if request.operation == "normalize":
            payload = {"stages": stages}
        else:
            tables = stages[-1]["tables"]
            payload = {"tables": tables, "ddl": ddl(tables), "er_puml": er_puml(tables)}
    payload.update(claim="NO_PROOF", requirement_bindings=bindings,
                   requirement_binding_scope="initial-schema-caller-associations",
                   review_authenticated=False, semantic_correspondence_proved=False)
    return finish_generation(payload, request=request, context=context, input_identity=identity,
                             workflow="database-design", input_content=content)
