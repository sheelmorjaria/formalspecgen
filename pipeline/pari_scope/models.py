# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Closed input language; binary targets are exact integers, never truthy values."""

from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, model_validator

PROFILE = "pari-scope19-projection-v1"
MAX_INPUT_BYTES = 128000
MAX_AUDIT_BYTES = 1000000


class World(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: StrictStr = Field(pattern=r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")
    bits: StrictStr = Field(pattern=r"^[01]{0,8}$")
    target: StrictInt = Field(ge=0, le=1)


class ScopeInput(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    question: StrictStr = Field(min_length=1, max_length=300)
    operators: tuple[StrictStr, ...] = Field(max_length=8)
    worlds: tuple[World, ...] = Field(max_length=256)
    allowed: tuple[StrictStr, ...] = Field(max_length=8)
    weights: tuple[StrictInt, ...] | None

    @model_validator(mode="after")
    def finite_language(self):
        import re

        if (
            not self.question.strip()
            or not self.question.strip(
                "\u0009\u000a\u000b\u000c\u000d\u0020\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
            )
            or "\0" in self.question
            or len(self.question.encode("utf-16-le")) // 2 > 300
        ):
            raise ValueError("question requires 1-300 UTF-16 units without NUL")
        if len(set(self.operators)) != len(self.operators) or any(
            not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,31}", k) for k in self.operators
        ):
            raise ValueError(
                "operators require unique ASCII names of at most 32 characters"
            )
        if len(set(self.allowed)) != len(self.allowed) or not set(self.allowed) <= set(
            self.operators
        ):
            raise ValueError("allowed must be a distinct subset of declared operators")
        if len({w.id for w in self.worlds}) != len(self.worlds) or any(
            len(w.bits) != len(self.operators) for w in self.worlds
        ):
            raise ValueError(
                "world IDs must be unique and bits must follow operator order"
            )
        if self.weights is not None and (
            len(self.weights) != len(self.worlds)
            or any(not 1 <= v <= 1000000 for v in self.weights)
        ):
            raise ValueError(
                "weights require one positive integer at most one million per world"
            )
        return self

    def engine_input(self):
        return self.model_dump(mode="json", exclude={"schema_version"})


class ProjectionDocument(ScopeInput):
    schema_version: Literal["formalspecgen-pari-scope19-input-v1"]


def example():
    return ProjectionDocument(
        schema_version="formalspecgen-pari-scope19-input-v1",
        question="May the batch be issued?",
        operators=("Approved", "Enough", "Hold"),
        allowed=("Approved", "Enough"),
        weights=None,
        worlds=tuple(
            World(id=f"W{i}", bits=f"{i:03b}", target=int(i == 6)) for i in range(8)
        ),
    )


def bounded_tree(value):
    pending = [(value, 0)]
    count = 0
    while pending:
        current, depth = pending.pop()
        count += 1
        if count > 32768 or depth > 16:
            raise ValueError("projection JSON complexity limit exceeded")
        if isinstance(current, dict):
            pending.extend((v, depth + 1) for v in current.values())
        elif isinstance(current, list):
            pending.extend((v, depth + 1) for v in current)
