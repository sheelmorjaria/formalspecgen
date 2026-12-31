# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Bounded shared catalogue. Source spans are Unicode character offsets [start,end)."""
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, StrictInt, field_validator, model_validator


class Record(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)

    @field_validator('*', mode='before')
    @classmethod
    def no_nul(cls,value):
        if isinstance(value,str) and '\0' in value:
            raise ValueError('NUL characters are not permitted')
        return value


class Document(Record):
    id: str = Field(pattern=r'^DOC-[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
    title: str = Field(min_length=1,max_length=160)
    text: str = Field(min_length=1,max_length=16000)


class SourceReference(Record):
    document_id: str
    start: StrictInt = Field(ge=0)
    end: StrictInt = Field(ge=1)
    quote: str = Field(min_length=1,max_length=2000)


class Candidate(Record):
    origin: Literal['DECLARED','AI_PROPOSED'] = 'DECLARED'


class Requirement(Candidate):
    id: str = Field(pattern=r'^REQ-[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
    text: str = Field(min_length=1,max_length=1000)
    kind: Literal['functional','nonfunctional','constraint'] = 'functional'
    acceptance: tuple[str,...] = Field(default=(),max_length=16)
    source_refs: tuple[SourceReference,...] = Field(min_length=1,max_length=16)


class Term(Candidate):
    id: str = Field(pattern=r'^TERM-[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
    name: str = Field(min_length=1,max_length=80)
    definition: str = Field(min_length=1,max_length=1000)
    aliases: tuple[str,...] = Field(default=(),max_length=16)


class Actor(Candidate):
    id: str = Field(pattern=r'^ACT-[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
    name: str = Field(min_length=1,max_length=120)
    requirements: tuple[str,...] = Field(default=(),max_length=16)


class Step(Candidate):
    id: str = Field(pattern=r'^STEP-[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
    actor: str
    target_actor: str | None = None
    action: str = Field(min_length=1,max_length=240)
    requirements: tuple[str,...] = Field(default=(),max_length=16)


class Alternative(Candidate):
    id: str = Field(pattern=r'^ALT-[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
    after_step: str
    condition: str = Field(min_length=1,max_length=240)
    steps: tuple[Step,...] = Field(default=(),max_length=16)
    outcome: str = Field(min_length=1,max_length=240)
    preserves: tuple[str,...] = Field(default=(),max_length=16)


class UseCase(Candidate):
    id: str = Field(pattern=r'^UC-[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
    name: str = Field(min_length=1,max_length=160)
    primary_actor: str
    requirements: tuple[str,...] = Field(min_length=1,max_length=16)
    preconditions: tuple[str,...] = Field(default=(),max_length=16)
    main_flow: tuple[Step,...] = Field(min_length=1,max_length=32)
    alternatives: tuple[Alternative,...] = Field(default=(),max_length=8)
    postconditions: tuple[str,...] = Field(default=(),max_length=16)


class ModelLink(Candidate):
    requirement: str
    target_kind: Literal['database_column','v2_invariant','v2_operation']
    target: str = Field(min_length=1,max_length=128)


class Catalogue(Record):
    schema_version: Literal['formalspecgen-requirements-v1'] = 'formalspecgen-requirements-v1'
    status: Literal['CANDIDATE'] = 'CANDIDATE'
    title: str = Field(min_length=1,max_length=160)
    documents: tuple[Document,...] = Field(min_length=1,max_length=16)
    requirements: tuple[Requirement,...] = Field(min_length=1,max_length=128)
    glossary: tuple[Term,...] = Field(default=(),max_length=64)
    actors: tuple[Actor,...] = Field(default=(),max_length=32)
    use_cases: tuple[UseCase,...] = Field(default=(),max_length=16)
    assumptions: tuple[str,...] = Field(default=(),max_length=32)
    model_links: tuple[ModelLink,...] = Field(default=(),max_length=128)

    @model_validator(mode='after')
    def references(self):
        documents={d.id:d for d in self.documents}
        requirements={r.id for r in self.requirements}
        actors={a.id for a in self.actors}
        all_items=[*self.documents,*self.requirements,*self.glossary,*self.actors,*self.use_cases]
        for uc in self.use_cases:
            all_items.extend(uc.main_flow);all_items.extend(uc.alternatives)
            for alternative in uc.alternatives:all_items.extend(alternative.steps)
        if len({x.id for x in all_items})!=len(all_items):
            raise ValueError('catalogue identifiers must be globally unique')
        for requirement in self.requirements:
            for ref in requirement.source_refs:
                source=documents.get(ref.document_id)
                if source is None or not ref.start<ref.end<=len(source.text) or source.text[ref.start:ref.end]!=ref.quote:
                    raise ValueError('source reference must match an exact captured document span')
        for item in [*self.actors,*self.use_cases,*(s for u in self.use_cases for s in u.main_flow),
                     *(s for u in self.use_cases for a in u.alternatives for s in a.steps)]:
            if len(set(item.requirements))!=len(item.requirements) or not set(item.requirements)<=requirements:
                raise ValueError('unknown or duplicate requirement reference')
        for uc in self.use_cases:
            if uc.primary_actor not in actors:raise ValueError('use case references an unknown actor')
            main={s.id for s in uc.main_flow}
            for alternative in uc.alternatives:
                if alternative.after_step not in main:raise ValueError('alternative references an absent main-flow step')
            for step in [*uc.main_flow,*(s for a in uc.alternatives for s in a.steps)]:
                if step.actor not in actors or (step.target_actor is not None and step.target_actor not in actors):
                    raise ValueError('step references an unknown actor')
        if any(link.requirement not in requirements for link in self.model_links):
            raise ValueError('model link references an unknown requirement')
        # Bound descriptive collections as well as their item counts.
        strings=[*(a for r in self.requirements for a in r.acceptance),
                 *(a for t in self.glossary for a in t.aliases),*self.assumptions,
                 *(a for u in self.use_cases for a in (*u.preconditions,*u.postconditions)),
                 *(a for u in self.use_cases for f in u.alternatives for a in f.preserves)]
        if any(not x.strip() or len(x)>1000 or '\0' in x for x in strings):
            raise ValueError('descriptive list items must be bounded nonempty text')
        return self


def parse(document):
    if isinstance(document,dict) and document.get('schema')=='formalspecgen-generation-result-v1':
        nested=document.get('result')
        if not isinstance(nested,dict):raise ValueError('invalid catalogue result envelope')
        document=nested.get('catalogue')
    elif isinstance(document,dict) and 'catalogue' in document:
        document=document['catalogue']
    return Catalogue.model_validate(document)
