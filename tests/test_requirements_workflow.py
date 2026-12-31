"""Candidate provenance, exact source spans and shared interfaces."""
import copy
import json
from pathlib import Path
import pytest
import mcp_server
from pipeline import cli,llm,config
from pipeline.requirements.example import example
from pipeline.requirements.models import Catalogue,parse
from pipeline.requirements.lint import lint
from pipeline.requirements.workflow import RequirementsRequest,run
from pipeline.workflow_contracts import WorkflowContext
from pipeline.mcp_policy import MCPPolicyViolation


@pytest.fixture
def catalogue(tmp_path,monkeypatch):
    monkeypatch.chdir(tmp_path)
    path=tmp_path/'requirements.json';path.write_text(example().model_dump_json(indent=2))
    return path


@pytest.mark.parametrize('operation',['example','validate','lint'])
def test_requirements_cli_mcp_and_provenance(catalogue,capsys,operation):
    source=None if operation=='example' else 'requirements.json'
    remote=mcp_server.requirements_workflow(operation,source)
    assert remote['request_satisfied'] and remote['claim']=='NO_PROOF'
    args=['requirements',operation,*([source] if source else []),'--json','-']
    assert cli.main(args)==0
    assert json.loads(capsys.readouterr().out)['result']=={k:v for k,v in remote.items() if k!='mcp_admission'}
    assert remote['result']['catalogue']['status']=='CANDIDATE'
    assert not remote['result']['review_authenticated']


@pytest.mark.parametrize('mutation',['duplicate','span','quote','document','requirement','actor','alternative','link','review','nul'])
def test_structural_errors_do_not_become_candidates(catalogue,mutation):
    data=json.loads(catalogue.read_text())
    if mutation=='duplicate':data['requirements'].append(data['requirements'][0])
    if mutation=='span':data['requirements'][0]['source_refs'][0]['end']=99999
    if mutation=='quote':data['requirements'][0]['source_refs'][0]['quote']='invented source'
    if mutation=='document':data['requirements'][0]['source_refs'][0]['document_id']='DOC-UNKNOWN'
    if mutation=='requirement':data['use_cases'][0]['requirements']=['REQ-UNKNOWN']
    if mutation=='actor':data['use_cases'][0]['main_flow'][0]['target_actor']='ACT-UNKNOWN'
    if mutation=='alternative':data['use_cases'][0]['alternatives'][0]['after_step']='STEP-UNKNOWN'
    if mutation=='link':data['model_links']=[{'requirement':'REQ-UNKNOWN','target_kind':'database_column','target':'stock.value'}]
    if mutation=='review':data['status']='REVIEWED'
    if mutation=='nul':data['title']='bad\0title'
    catalogue.write_text(json.dumps(data))
    result=mcp_server.requirements_workflow('validate','requirements.json')
    assert not result['request_satisfied'] and result['claim']=='NO_PROOF'


def test_lint_labels_heuristics_instead_of_claiming_contradictions(catalogue):
    data=json.loads(catalogue.read_text())
    data['requirements'][0]['text']='The service must be fast and appropriate.'
    data['requirements'][1]['text']=data['requirements'][0]['text'];data['requirements'][1]['acceptance']=[]
    data['glossary'].append({'id':'TERM-OTHER','name':'Other','definition':'Declared other meaning','aliases':['RESERVATION']})
    data['use_cases']=[]
    findings=lint(Catalogue.model_validate(data))
    assert {'AMBIGUOUS_WORD','POSSIBLE_DUPLICATE_REQUIREMENT','MISSING_ACCEPTANCE_CRITERIA','GLOSSARY_ALIAS_COLLISION','NO_USE_CASES'}<={f['code'] for f in findings}
    assert any(f['basis']=='LINGUISTIC_HEURISTIC' for f in findings)


def test_extraction_binds_original_source_and_forces_candidate_origin(catalogue,monkeypatch):
    text='Reserve available inventory.';(catalogue.parent/'brief.txt').write_text(text)
    value=example().model_dump(mode='json')
    for r in value['requirements']:r['source_refs']=[{'document_id':'DOC-INPUT','start':0,'end':len(text),'quote':text}]
    monkeypatch.setattr(config,'OPENAI_MODEL','fixture')
    monkeypatch.setattr(llm,'_chat_fn',lambda _:lambda *args:(json.dumps(value),'fixture',{}))
    result=mcp_server.requirements_workflow('extract','brief.txt','openai')
    assert result['request_satisfied'],result
    model=result['result']['catalogue']
    assert model['documents'][0]['text']==text
    assert all(r['origin']=='AI_PROPOSED' for r in model['requirements'])
    assert model['use_cases'][0]['main_flow'][0]['origin']=='AI_PROPOSED'
    assert not mcp_server.requirements_workflow('extract','brief.txt','openai','unapproved')['request_satisfied']


@pytest.mark.parametrize('reply',[None,'[]','{}','not json',{'status':'REVIEWED'}])
def test_invalid_provider_results_fail_closed(catalogue,monkeypatch,reply):
    (catalogue.parent/'brief.txt').write_text('Inventory brief')
    raw=json.dumps(reply) if isinstance(reply,(dict,list)) else reply
    monkeypatch.setattr(llm,'_chat_fn',lambda _:lambda *args:(raw,'fixture',{}))
    assert not mcp_server.requirements_workflow('extract','brief.txt','ollama')['request_satisfied']


def test_provider_permission_and_publication(catalogue,monkeypatch):
    request=RequirementsRequest('extract','brief.txt','ollama')
    with pytest.raises(MCPPolicyViolation):run(request,WorkflowContext.for_cli(('workspace_read',)))
    monkeypatch.setattr(llm,'_chat_fn',lambda *a:pytest.fail('provider selected'))
    result=mcp_server.requirements_workflow('validate','requirements.json',publish=True)
    assert result['publication']['status']=='COMMITTED'
    artifact=next(a['path'] for n,a in result['publication']['artifacts'].items() if n.endswith('/generated.json'))
    assert mcp_server.requirements_workflow('lint',artifact)['request_satisfied']


@pytest.mark.parametrize('args',[('example','requirements.json',None),('extract','requirements.json',None),('lint','requirements.json','ollama'),('validate',None,None),('unknown',None,None)])
def test_invalid_request_combinations(args):
    with pytest.raises(ValueError):RequirementsRequest(*args)


def test_extraction_input_limits_and_malformed_envelopes(catalogue,monkeypatch):
    from pipeline.requirements.workflow import extract
    request=RequirementsRequest('extract','brief.txt','openai')
    context=WorkflowContext.for_cli(request.required_effects())
    monkeypatch.setattr(llm,'_chat_fn',lambda *a:pytest.fail('oversize input reached provider'))
    for text in ('',' '*10,'x'*16001):
        with pytest.raises(ValueError):extract(text,request,context)
    with pytest.raises(ValueError):parse({'schema':'formalspecgen-generation-result-v1','result':None})
    with pytest.raises(ValueError):RequirementsRequest('extract','brief.txt','openai',' ')
    value=example().model_dump(mode='json');value['assumptions']=['\0invalid']
    with pytest.raises(ValueError):Catalogue.model_validate(value)
