"""Closed, bounded rule language: comparisons and conjunction, with no eval."""
from typing import Literal
from pydantic import Field, StrictBool, StrictInt, model_validator
from pipeline.requirements.models import Record


class Variable(Record):
    name: str = Field(pattern=r'^[a-z][a-z0-9_]{0,31}$')
    kind: Literal['bool','int']
    minimum: StrictInt | None = None
    maximum: StrictInt | None = None

    @model_validator(mode='after')
    def bounds(self):
        if self.kind=='bool':
            if self.minimum is not None or self.maximum is not None:raise ValueError('Boolean variables have no numeric bounds')
        elif self.minimum is None or self.maximum is None or not -1000000<=self.minimum<=self.maximum<=1000000 or self.maximum-self.minimum>15:
            raise ValueError('integer domains require ordered bounds, at most 16 values and magnitude at most one million')
        return self

    def values(self):return (False,True) if self.kind=='bool' else range(self.minimum,self.maximum+1)


class Predicate(Record):
    field: str
    operator: Literal['eq','ne','lt','le','gt','ge']
    value: StrictBool | StrictInt | None = None
    other_field: str | None = None

    @model_validator(mode='after')
    def operand(self):
        if (self.value is None)==(self.other_field is None):raise ValueError('choose exactly one comparison operand')
        return self


class Action(Record):
    id: str = Field(pattern=r'^ACTION-[A-Za-z0-9_.-]{1,64}$')
    label: str = Field(min_length=1,max_length=240)
    kind: Literal['outcome','obligation']='outcome'


class Rule(Record):
    id: str = Field(pattern=r'^RULE-[A-Za-z0-9_.-]{1,64}$')
    conditions: tuple[Predicate,...] = Field(default=(),max_length=16)
    actions: tuple[str,...] = Field(min_length=1,max_length=32)
    requirements: tuple[str,...] = Field(default=(),max_length=16)


class Table(Record):
    schema_version: Literal['formalspecgen-decision-table-v1']='formalspecgen-decision-table-v1'
    status: Literal['CANDIDATE']='CANDIDATE'
    id: str = Field(pattern=r'^RULESET-[A-Za-z0-9_.-]{1,64}$')
    title: str = Field(min_length=1,max_length=160)
    catalogue_sha256: str | None = Field(default=None,pattern=r'^[a-f0-9]{64}$')
    variables: tuple[Variable,...] = Field(min_length=1,max_length=8)
    admissibility: tuple[Predicate,...] = Field(default=(),max_length=16)
    actions: tuple[Action,...] = Field(min_length=1,max_length=32)
    rules: tuple[Rule,...] = Field(min_length=1,max_length=64)

    @model_validator(mode='after')
    def integrity(self):
        variables={v.name:v for v in self.variables};actions={a.id:a for a in self.actions}
        if len(variables)!=len(self.variables) or len(actions)!=len(self.actions) or len({r.id for r in self.rules})!=len(self.rules):raise ValueError('duplicate identifiers')
        for p in (*self.admissibility,*(p for r in self.rules for p in r.conditions)):
            if p.field not in variables or p.other_field is not None and p.other_field not in variables:raise ValueError('unknown predicate variable')
            kind=variables[p.field].kind
            rhs=variables[p.other_field].kind if p.other_field else ('bool' if type(p.value) is bool else 'int')
            if kind!=rhs or kind=='bool' and p.operator not in ('eq','ne'):raise ValueError('comparison type mismatch')
        for rule in self.rules:
            if len(set(rule.actions))!=len(rule.actions) or any(a not in actions for a in rule.actions):raise ValueError('unknown or duplicate action')
            if sum(actions[a].kind=='outcome' for a in rule.actions)!=1:raise ValueError('each row requires exactly one outcome')
            if len(set(rule.requirements))!=len(rule.requirements):raise ValueError('duplicate requirement reference')
        return self


def parse(value):
    if isinstance(value,dict) and value.get('schema')=='formalspecgen-generation-result-v1':value=value.get('result')
    if isinstance(value,dict) and 'table' in value:value=value['table']
    return Table.model_validate(value)
