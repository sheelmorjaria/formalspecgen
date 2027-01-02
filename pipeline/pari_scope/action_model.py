# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Versioned finite symbolic output sets; no transition or execution semantics."""

from typing import Literal
from pydantic import Field, StrictStr, field_validator, model_validator
from pipeline.rules.models import Action
from .models import ScopeInput, World
from .rules_projection import Record, NamedPredicate, Source

PROFILE = "complete-action-projection-v1"


class Specification(Record):
    schema_version: Literal["formalspecgen-rules-action-projection-v1"]
    question: StrictStr
    table: Source
    catalogue: Source | None = None
    predicates: tuple[NamedPredicate, ...] = Field(max_length=8)
    allowed: tuple[StrictStr, ...] = Field(max_length=8)

    @model_validator(mode="after")
    def vocabulary(self):
        ScopeInput(
            question=self.question,
            operators=tuple(p.name for p in self.predicates),
            allowed=self.allowed,
            worlds=(),
            weights=None,
        )
        return self


class ActionWorld(Record):
    id: StrictStr = Field(pattern=r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")
    bits: StrictStr = Field(pattern=r"^[01]{0,8}$")
    outputs: tuple[StrictStr, ...] = Field(min_length=1, max_length=32)

    @field_validator("outputs")
    @classmethod
    def output_set(cls, value):
        if len(value) != len(set(value)):
            raise ValueError("duplicate declared action in case")
        return tuple(sorted(value))


class Projection(Record):
    schema_version: Literal["formalspecgen-action-projection-input-v1"]
    question: StrictStr
    operators: tuple[StrictStr, ...] = Field(max_length=8)
    allowed: tuple[StrictStr, ...] = Field(max_length=8)
    actions: tuple[Action, ...] = Field(min_length=1, max_length=32)
    worlds: tuple[ActionWorld, ...] = Field(max_length=256)

    @model_validator(mode="after")
    def finite_language(self):
        ScopeInput(
            question=self.question,
            operators=self.operators,
            allowed=self.allowed,
            worlds=tuple(World(id=w.id, bits=w.bits, target=0) for w in self.worlds),
            weights=None,
        )
        actions = {a.id: a for a in self.actions}
        if len(actions) != len(self.actions):
            raise ValueError("duplicate action identity")
        for world in self.worlds:
            if any(a not in actions for a in world.outputs):
                raise ValueError("unknown action identity in case")
            if sum(actions[a].kind == "outcome" for a in world.outputs) != 1:
                raise ValueError(
                    "each case requires exactly one outcome and its obligation set"
                )
        return self
