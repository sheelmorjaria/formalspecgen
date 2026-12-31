"""Finite enumeration, independent truth-table oracles and fail-closed bindings."""
import itertools
import json
import pytest
import mcp_server
from pipeline import cli
from pipeline.generation_workflows import sha256
from pipeline.requirements.example import example as catalogue_example
from pipeline.rules.example import example
from pipeline.rules.models import Table
from pipeline.rules.analysis import analyse
from pipeline.rules.workflow import RulesRequest,run
from pipeline.workflow_contracts import WorkflowContext
from pipeline.mcp_policy import MCPPolicyViolation


@pytest.fixture
def table(tmp_path,monkeypatch):
    monkeypatch.chdir(tmp_path);p=tmp_path/'rules.json';p.write_text(example().model_dump_json());return p


@pytest.mark.parametrize('operation',['example','check','derive-tests'])
def test_rules_interfaces(table,capsys,operation):
    source=None if operation=='example' else 'rules.json'
    remote=mcp_server.rules_workflow(operation,source)
    assert remote['request_satisfied'],remote
    assert cli.main(['rules',operation,*([source] if source else []),'--json','-'])==0
    assert json.loads(capsys.readouterr().out)['result']=={k:v for k,v in remote.items() if k!='mcp_admission'}
    assert remote['claim']=='NO_PROOF'


def test_inventory_exhaustive_oracle_and_equality():
    table=example();analysis=analyse(table)
    assert analysis['grid_size']==40 and analysis['counts']=={'admissible':40,'uncovered':0,'overlapping':0,'conflicting':0}
    assert analysis['unreachable_rules']==[]
    assert analysis['redundant_conditions']==[{'rule':'RULE-STOCK','condition_index':1}]  # stock >= 0 already implies positive quantity here
    for auth,quantity,stock in itertools.product((False,True),range(-1,4),range(4)):
        from pipeline.rules.analysis import predicate
        hits=[r for r in table.rules if all(predicate(p,{'authenticated':auth,'quantity':quantity,'stock':stock}) for p in r.conditions)]
        expected='auth' if not auth else 'quantity' if quantity<=0 else 'stock' if quantity>stock else 'reserve'
        assert len(hits)==1 and hits[0].actions[0]=='ACTION-'+expected
    assert any('equality:quantity=stock' in t['reasons'] for t in analysis['tests'])
    assert all(t['execution']=='NOT_EXECUTED' and t['oracle_status']=='DECLARED' for t in analysis['tests'])


def test_gaps_conflicts_redundancy_unreachable_and_witness_caps():
    raw=example().model_dump(mode='json');raw['rules']=raw['rules'][:1]
    raw['rules'].append({'id':'RULE-OVERLAP','actions':['ACTION-reserve']})
    raw['rules'].append({'id':'RULE-UNREACHABLE','conditions':[{'field':'quantity','operator':'gt','value':999}],'actions':['ACTION-stock']})
    analysis=analyse(Table.model_validate(raw))
    assert analysis['counts']['conflicting']==20 and analysis['unreachable_rules']==['RULE-UNREACHABLE']
    assert any(t['oracle_status']=='AMBIGUOUS' and t['expected_actions'] is None for t in analysis['tests'])
    raw['rules']=raw['rules'][:1];raw['rules'][0]['conditions'].append({'field':'quantity','operator':'ge','value':-1})
    analysis=analyse(Table.model_validate(raw));assert analysis['counts']['uncovered']==20
    assert analysis['redundant_conditions']==[{'rule':'RULE-AUTH','condition_index':1}]
    assert any(t['oracle_status']=='UNSPECIFIED' and t['expected_actions'] is None for t in analysis['tests'])
    raw['admissibility']=[{'field':'authenticated','operator':'eq','value':True}]
    assert analyse(Table.model_validate(raw))['counts']['admissible']==20
    raw['variables'][1]['maximum']=14;raw['variables'][2]['maximum']=15
    a=analyse(Table.model_validate(raw));assert a['counts']['uncovered']==256 and len(a['witnesses']['uncovered'])==32


@pytest.mark.parametrize('limits',[(1,8000000,256),(4096,1,256),(4096,8000000,1)])
def test_exhaustion_never_returns_partial_analysis(limits):
    with pytest.raises(ValueError):analyse(example(),*limits)


@pytest.mark.parametrize('mutation',['bool_bounds','int_bounds','duplicate','variable','type','action','outcome','operand','duplicate_action','duplicate_requirement','review'])
def test_malformed_rules_rejected(table,mutation):
    raw=json.loads(table.read_text())
    if mutation=='bool_bounds':raw['variables'][0]['minimum']=0
    if mutation=='int_bounds':raw['variables'][1]['maximum']=100
    if mutation=='duplicate':raw['variables'].append(raw['variables'][0])
    if mutation=='variable':raw['rules'][0]['conditions'][0]['field']='missing'
    if mutation=='type':raw['rules'][0]['conditions'][0]['value']=0
    if mutation=='action':raw['rules'][0]['actions']=['ACTION-unknown']
    if mutation=='outcome':raw['rules'][0]['actions']=['ACTION-preserve']
    if mutation=='operand':raw['rules'][0]['conditions'][0]['other_field']='stock'
    if mutation=='duplicate_action':raw['rules'][0]['actions']*=2
    if mutation=='duplicate_requirement':raw['rules'][0]['requirements']=['REQ-X','REQ-X']
    if mutation=='review':raw['status']='REVIEWED'
    table.write_text(json.dumps(raw));assert not mcp_server.rules_workflow('check','rules.json')['request_satisfied']


def test_catalogue_digest_binding_and_publication(table):
    catalogue=table.parent/'catalogue.json';catalogue.write_text(catalogue_example().model_dump_json())
    remote=mcp_server.rules_workflow('example',catalogue='catalogue.json',publish=True)
    assert remote['publication']['status']=='COMMITTED' and remote['result']['binding']=='DIGEST_BOUND_DECLARATIONS'
    table.write_text(json.dumps(remote['result']['table']))
    assert mcp_server.rules_workflow('derive-tests','rules.json','catalogue.json')['request_satisfied']
    assert not mcp_server.rules_workflow('check','rules.json')['request_satisfied']
    catalogue.write_text(catalogue.read_text()+' ')
    assert not mcp_server.rules_workflow('check','rules.json','catalogue.json')['request_satisfied']
    raw=json.loads(table.read_text());raw['catalogue_sha256']=sha256(catalogue.read_bytes());raw['rules'][0]['requirements']=['REQ-UNKNOWN'];table.write_text(json.dumps(raw))
    assert not mcp_server.rules_workflow('check','rules.json','catalogue.json')['request_satisfied']


def test_permissions_and_aggregate_capture(table):
    request=RulesRequest('check','rules.json')
    with pytest.raises(MCPPolicyViolation):run(request,WorkflowContext.for_cli(()))
    (table.parent/'catalogue.json').write_text(catalogue_example().model_dump_json())
    request=RulesRequest('check','rules.json','catalogue.json')
    with pytest.raises(ValueError):run(request,WorkflowContext.for_cli(request.required_effects(),resource_budget={'max_input_bytes':len(table.read_bytes())}))
    (table.parent/'link.json').symlink_to(table)
    assert not mcp_server.rules_workflow('check','link.json')['request_satisfied']


@pytest.mark.parametrize('args',[('invalid',),('example','rules.json'),('check',),('example',None,None,True),('example',None,None,4096,0),('example',None,None,4096,8000000,513)])
def test_bad_requests(args):
    with pytest.raises(ValueError):RulesRequest(*args)
