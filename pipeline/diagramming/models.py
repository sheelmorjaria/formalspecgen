# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Versioned, bounded view data. Provenance never grants review or proof authority."""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class StrictRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SourceRef(StrictRecord):
    input_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    pointer: str = Field(max_length=2048)


class Attribute(StrictRecord):
    id: str = Field(pattern=r"^a_[a-f0-9]{64}$")
    label: str = Field(min_length=1, max_length=512)
    source_refs: tuple[SourceRef, ...] = Field(min_length=1, max_length=32)


class Node(StrictRecord):
    id: str = Field(pattern=r"^n_[a-f0-9]{64}$")
    label: str = Field(min_length=1, max_length=512)
    attributes: tuple[Attribute, ...] = Field(default=(), max_length=16)
    kind: Literal["model", "actor", "usecase", "activity", "start", "end"] = "model"
    initial: bool = Field(default=False, strict=True)
    source_refs: tuple[SourceRef, ...] = Field(min_length=1, max_length=32)


class Edge(StrictRecord):
    id: str = Field(pattern=r"^e_[a-f0-9]{64}$")
    scenario: str | None = Field(default=None, max_length=512)
    source: str
    target: str
    label: str = Field(min_length=1, max_length=512)
    source_refs: tuple[SourceRef, ...] = Field(min_length=1, max_length=32)


class Diagram(StrictRecord):
    schema_version: Literal["formalspecgen-diagram-v1"] = "formalspecgen-diagram-v1"
    view: Literal["class", "erd", "state", "usecase", "activity", "sequence"]
    title: str = Field(min_length=1, max_length=512)
    input_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    origin: Literal["MODEL_DERIVED"] = "MODEL_DERIVED"
    review: Literal["NOT_AUTHENTICATED"] = "NOT_AUTHENTICATED"
    formal_validation: Literal["NOT_PERFORMED"] = "NOT_PERFORMED"
    applicability: Literal["NOT_ASSESSED"] = "NOT_ASSESSED"
    claim: Literal["NO_PROOF"] = "NO_PROOF"
    nodes: tuple[Node, ...] = Field(min_length=1, max_length=64)
    edges: tuple[Edge, ...] = Field(default=(), max_length=256)

    @model_validator(mode="after")
    def graph_integrity(self):
        nodes = {n.id for n in self.nodes}
        elements = [*self.nodes, *self.edges, *(a for n in self.nodes for a in n.attributes)]
        if len({e.id for e in elements}) != len(elements):
            raise ValueError("diagram element identifiers must be unique")
        if any(e.source not in nodes or e.target not in nodes for e in self.edges):
            raise ValueError("diagram edge references an absent node")
        if any(r.input_sha256 != self.input_sha256 for e in elements for r in e.source_refs):
            raise ValueError("element source identity differs from the captured input")
        if self.view == "state" and sum(n.initial for n in self.nodes) != 1:
            raise ValueError("state views require exactly one initial node")
        if self.view != "state" and any(n.initial for n in self.nodes):
            raise ValueError("relational views do not have initial states")
        return self
