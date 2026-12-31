"""Shared CLI/MCP entry for finite tables, with optional catalogue binding."""
from dataclasses import dataclass,asdict
from pipeline import db_model
from pipeline.bounded_inputs import CaptureBudget
from pipeline.generation_workflows import MAX_INPUT,capture_source,check_path,effects,finish_generation
from pipeline.requirements.models import parse as parse_catalogue
from .models import parse
from .example import example
from .analysis import analyse


@dataclass(frozen=True)
class RulesRequest:
    operation: str
    source: str | None = None
    catalogue: str | None = None
    max_cases: int = 4096
    max_evaluations: int = 8000000
    max_tests: int = 256
    publish: bool = False

    def __post_init__(self):
        if self.operation not in ('example','check','derive-tests'):raise ValueError('unsupported rules operation')
        if self.operation=='example':
            if self.source is not None:raise ValueError('example does not accept a table source')
        else:check_path(self.source)
        if self.catalogue is not None:check_path(self.catalogue)
        for value,limit in ((self.max_cases,4096),(self.max_evaluations,8000000),(self.max_tests,512)):
            if type(value) is not int or not 1<=value<=limit:raise ValueError('invalid analysis limit')
        self.required_effects()

    def required_effects(self):return effects(self.source or self.catalogue,self.publish)
    def as_dict(self):return asdict(self)


def bind(table,catalogue,identity):
    references={r for row in table.rules for r in row.requirements}
    if catalogue is None:
        if table.catalogue_sha256 is not None or references:raise ValueError('linked rules require captured catalogue')
        return 'UNBOUND'
    if table.catalogue_sha256!=identity['sha256']:raise ValueError('rules catalogue digest mismatch; rebind explicitly')
    if references-{r.id for r in catalogue.requirements}:raise ValueError('unknown requirement link')
    return 'DIGEST_BOUND_DECLARATIONS'


def run(request,context):
    for effect in request.required_effects():context.require(effect)
    budget=CaptureBudget(min(MAX_INPUT,context.resource_budget.get('max_input_bytes',MAX_INPUT)),2)
    catalogue=None;identities={};artifacts={}
    if request.catalogue:
        content,identities['catalogue']=capture_source(request.catalogue,context,budget)
        catalogue=parse_catalogue(db_model.decode(content));artifacts['catalogue.json']=content
    content=None
    if request.source:
        content,identities['table']=capture_source(request.source,context,budget);table=parse(db_model.decode(content))
    else:table=example(identities.get('catalogue',{}).get('sha256'))
    binding=bind(table,catalogue,identities.get('catalogue'))
    analysis=analyse(table,request.max_cases,request.max_evaluations,request.max_tests)
    if request.operation!='derive-tests':analysis.pop('tests')
    return finish_generation({'table':table.model_dump(mode='json'),'binding':binding,'analysis':analysis},request=request,context=context,
      input_identity=identities,input_content=content,generated_artifacts=artifacts,workflow='rules',status='FINITE_ANALYSIS')
