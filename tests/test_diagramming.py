"""Design views preserve source identity without granting review or proof authority."""
import copy
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import mcp_server
from pipeline import cli, db_model, design_studio
from pipeline.diagramming.models import Diagram
from pipeline.diagramming.plantuml import generate
from pipeline.diagramming.render import safe_svg, RenderingFailure
from pipeline.diagramming.views import extract
from pipeline.diagramming.workflow import DiagramRequest, diagram_workflow
from pipeline.generation_workflows import encoded
from pipeline.mcp_policy import MCPPolicyViolation, authorize_mcp_invocation
from pipeline.workflow_contracts import WorkflowContext


@pytest.fixture
def inputs(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path/'model.json').write_text(json.dumps({'model':db_model.example(),'requirement_bindings':[
        {'requirement_id':'REQ-1','table':'order_line','columns':['order_id']}]}))
    source=Path(__file__).resolve().parents[1]/'domains/v2/inventory.json'
    (tmp_path/'state.json').write_bytes(source.read_bytes())
    return tmp_path


@pytest.mark.parametrize('view,source',[('class','model.json'),('erd','model.json'),('state','state.json')])
def test_interfaces_preserve_element_ids_inputs_and_no_proof(inputs,capsys,view,source):
    remote=mcp_server.diagram_workflow('generate',source,view)
    assert remote['request_satisfied'],remote
    assert remote['claim']=='NO_PROOF'
    assert 'external_execution' not in remote['mcp_admission']['granted_effects']
    assert cli.main(['diagram','generate',source,'--view',view,'--json','-'])==0
    local=json.loads(capsys.readouterr().out)['result']
    assert local=={k:v for k,v in remote.items() if k!='mcp_admission'}
    graph=remote['result']['diagram']
    assert graph['input_sha256']==hashlib.sha256((inputs/source).read_bytes()).hexdigest()
    assert graph['origin']=='MODEL_DERIVED' and graph['review']=='NOT_AUTHENTICATED'
    assert graph['formal_validation']=='NOT_PERFORMED'
    assert remote['receipt']['output_sha256']==hashlib.sha256(encoded(remote['result'])).hexdigest()
    assert remote['result']['plantuml'].startswith('@startuml\n')
    selected=graph['nodes'][0]
    result=mcp_server.diagram_workflow('trace',source,view,element=selected['id'],expected_input_sha256=graph['input_sha256'])
    assert result['result']['trace']['element']['id']==selected['id']
    assert result['result']['trace']['captured_sources']
    assert mcp_server.diagram_workflow('validate',source,view)['request_satisfied']


def test_relationship_and_attribute_trace_includes_exact_captured_values(inputs):
    graph=mcp_server.diagram_workflow('generate','model.json','erd')['result']['diagram']
    for element in [graph['edges'][0],graph['nodes'][0]['attributes'][0]]:
        traced=mcp_server.diagram_workflow('trace','model.json','erd',element=element['id'],expected_input_sha256=graph['input_sha256'])
        assert traced['request_satisfied']
        assert traced['result']['trace']['captured_sources'][0]['value']
    assert mcp_server.diagram_workflow('generate','model.json','erd')['result']['requirement_associations'][0]['association']=='CALLER_DECLARED'
    document=json.loads((inputs/'model.json').read_text())
    document['model']['tables'].reverse()
    (inputs/'model.json').write_text(json.dumps(document))
    changed=mcp_server.diagram_workflow('generate','model.json','erd')['result']['diagram']
    assert {n['id'] for n in graph['nodes']}=={n['id'] for n in changed['nodes']}
    assert graph['input_sha256']!=changed['input_sha256']


def test_state_semantics_and_limits_do_not_return_partial_views(inputs):
    result=mcp_server.diagram_workflow('generate','state.json','state')
    graph=result['result']['diagram']
    assert len(graph['nodes'])==6 and sum(n['initial'] for n in graph['nodes'])==1
    assert {e['label'] for e in graph['edges']}
    for kwargs in ({'max_states':1},{'max_edges':1}):
        failed=mcp_server.diagram_workflow('generate','state.json','state',**kwargs)
        assert not failed['request_satisfied'] and 'result' not in failed
    domain=json.loads((inputs/'state.json').read_text())
    domain['actors']=2
    (inputs/'state.json').write_text(json.dumps(domain))
    assert not mcp_server.diagram_workflow('generate','state.json','state')['request_satisfied']


def test_caller_review_and_validation_labels_do_not_confer_authority(inputs):
    document=json.loads((inputs/'model.json').read_text())
    document['format']='formalspecgen-db-v1'
    document.update(review='HUMAN_REVIEWED',claim='DEDUCTIVE_PROOF',formal_validation='MODEL_VALIDATED')
    (inputs/'model.json').write_text(json.dumps(document))
    result=mcp_server.diagram_workflow('generate','model.json','class')
    assert result['request_satisfied']
    graph=result['result']['diagram']
    assert graph['review']=='NOT_AUTHENTICATED' and graph['claim']=='NO_PROOF'
    graph['review']='HUMAN_REVIEWED'
    with pytest.raises(ValueError): Diagram.model_validate(graph)


@pytest.mark.parametrize('changes',[{'operation':'edit'},{'view':'sequence'},{'source':''},
    {'element':'n_'+'0'*64},{'operation':'trace'},{'max_states':True},{'max_edges':0},
    {'max_states':65},{'max_edges':257},{'max_states':1},{'publish':'true'}, {'operation':'render'}])
def test_invalid_requests_stop_before_dispatch(inputs,changes):
    kwargs={'operation':'generate','source':'model.json','view':'class',**changes}
    result=mcp_server.diagram_workflow(**kwargs)
    assert not result['request_satisfied']


@pytest.mark.parametrize('source',['missing.json','../outside.json','linked.json'])
def test_capture_rejects_unsafe_inputs(inputs,source):
    (inputs/'linked.json').symlink_to(inputs/'model.json')
    assert not mcp_server.diagram_workflow('generate',source,'class')['request_satisfied']


def test_generator_cannot_reach_renderer_or_provider(inputs,monkeypatch):
    import pipeline.diagramming.render as rendering
    monkeypatch.setattr(rendering,'render',lambda *a,**kw:pytest.fail('renderer called'))
    assert mcp_server.diagram_workflow('generate','model.json','class')['request_satisfied']
    denied=authorize_mcp_invocation('diagram_workflow',mode='generate',language='model',backend='builtin-diagram',
        effects=('workspace_read','external_execution'))
    assert not denied.admitted
    context=WorkflowContext.for_cli(('workspace_read',))
    with pytest.raises(MCPPolicyViolation):
        diagram_workflow(DiagramRequest('render','model.json','class',publish=True),context)


def test_publication_contains_puml_input_and_manifest_without_replacement(inputs):
    first=mcp_server.diagram_workflow('generate','model.json','class',publish=True)
    assert first['request_satisfied']
    artifacts=first['publication']['artifacts']
    assert any(key.endswith('/diagram.puml') for key in artifacts)
    assert any(key.endswith('/captured-input') for key in artifacts)
    for record in artifacts.values():
        assert hashlib.sha256(Path(record['path']).read_bytes()).hexdigest()==record['sha256']
    second=mcp_server.diagram_workflow('generate','model.json','class',publish=True)
    assert first['publication']['receipt']['manifest_path']!=second['publication']['receipt']['manifest_path']


SVG='<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><text x="1" y="2">safe</text></svg>'


@pytest.mark.parametrize('bad',[
    SVG.replace('<text','<script').replace('</text>','</script>'),
    SVG.replace('<text','<foreignObject').replace('</text>','</foreignObject>'),
    SVG.replace(' x="1"',' onclick="alert(1)"'), SVG.replace(' x="1"',' href="https://example.com"'),
    SVG.replace('width="10"','width="90000"'), '<!DOCTYPE svg>'+SVG,
    SVG.replace('x="1"','style="fill:url(https://example.com/x)"'),
    SVG.replace('<text x="1" y="2">safe</text>','<style>@import "x";</style>'),
    '<html/>',SVG.replace('width="10"','width="auto"')])
def test_svg_export_rejects_active_external_or_excessive_content(bad):
    with pytest.raises(ValueError):safe_svg(bad)


def test_safe_svg_strips_comments_and_validates_local_references():
    svg=SVG.replace('<text','<!-- ignored --> <text').replace(' x="1"',' fill="url(#local)"')
    assert '<!--' not in safe_svg(svg)


def test_failed_render_retains_observation_without_success(inputs,monkeypatch):
    import pipeline.diagramming.render as rendering
    def fail(*a,**kw):raise RenderingFailure('sandbox unavailable',{'status':'SANDBOX_UNAVAILABLE','output':'blocked'})
    monkeypatch.setattr(rendering,'render',fail)
    result=mcp_server.diagram_workflow('render','model.json','class',publish=True)
    assert not result['request_satisfied'] and result['status']=='RENDER_FAILED'
    assert result['result']['rendering']['status']=='SANDBOX_UNAVAILABLE'
    assert result['publication']['status']=='COMMITTED'
    assert not any(key.endswith('.svg') for key in result['publication']['artifacts'])


def test_successful_render_retains_passive_svg_and_no_proof(inputs,monkeypatch):
    import pipeline.diagramming.render as rendering
    monkeypatch.setattr(rendering,'render',lambda *a,**kw:(safe_svg(SVG),{'status':'COMPLETED','output':SVG}))
    result=mcp_server.diagram_workflow('render','model.json','class',publish=True)
    assert result['request_satisfied'] and result['claim']=='NO_PROOF'
    assert any(key.endswith('/diagram.svg') for key in result['publication']['artifacts'])


def test_preview_is_local_and_complexity_and_schema_checks_fail_closed(inputs):
    source=(inputs/'model.json').read_text()
    preview=design_studio.preview(source,'class')
    assert preview['preview_only'] and not preview['durable_publication']
    assert design_studio.trace_element(source,'class',preview['diagram']['nodes'][0]['id'])
    for value in [None,{'a':{'b':{}}}]:
        if value is None:
            with pytest.raises(ValueError):design_studio.preview(value,'class')
    from pipeline.diagramming.views import bounded_document
    with pytest.raises(ValueError):bounded_document(list(range(20000)))
    deeply=1
    for _ in range(40):deeply=[deeply]
    with pytest.raises(ValueError):bounded_document(deeply)
    graph=Diagram.model_validate(preview['diagram'])
    bad=graph.model_dump(mode='json');bad['nodes'].append(bad['nodes'][0])
    with pytest.raises(ValueError):Diagram.model_validate(bad)
    bad=graph.model_dump(mode='json');bad['edges'][0]['target']='n_'+'0'*64
    with pytest.raises(ValueError):Diagram.model_validate(bad)
    bad=graph.model_dump(mode='json');bad['nodes'][0]['source_refs'][0]['input_sha256']='0'*64
    with pytest.raises(ValueError):Diagram.model_validate(bad)


def test_stable_identifier_does_not_allow_stale_source_navigation(inputs):
    result=mcp_server.diagram_workflow('generate','model.json','class')
    graph=result['result']['diagram'];node=graph['nodes'][0]
    document=json.loads((inputs/'model.json').read_text());document['model']['title']='Changed'
    (inputs/'model.json').write_text(json.dumps(document))
    traced=mcp_server.diagram_workflow('trace','model.json','class',element=node['id'],expected_input_sha256=graph['input_sha256'])
    assert not traced['request_satisfied'] and 'changed' in traced['message']


@pytest.mark.parametrize('status,exit_code,policy,timed_out,truncated',[
    ('COMPLETED',0,'ENFORCED',False,False),('TOOL_FAILED',1,'ENFORCED',False,False),
    ('COMPLETED',0,'NOT_ENFORCED',False,False),('COMPLETED',0,'ENFORCED',True,False),
    ('COMPLETED',0,'ENFORCED',False,True),('SANDBOX_UNAVAILABLE',125,'NOT_ENFORCED',False,False)])
def test_renderer_checks_snapshot_limits_and_fail_closed_observations(inputs,monkeypatch,status,exit_code,policy,timed_out,truncated):
    import pipeline.diagramming.render as rendering
    jar=inputs/'renderer.jar';jar.write_bytes(b'locked renderer fixture')
    monkeypatch.setenv('FORMALSPECGEN_PLANTUML_JAR',str(jar))
    monkeypatch.setattr(rendering,'PLANTUML_SHA256',hashlib.sha256(jar.read_bytes()).hexdigest())
    observation=SimpleNamespace(status=status,exit_code=exit_code,policy_compliance=policy,timed_out=timed_out,
        output_truncated=truncated,output=SVG,as_dict=lambda:{'status':status,'output':SVG})
    def execute(request):
        assert request.policy.network=='denied'
        assert request.policy.max_memory_bytes==1024**3 and request.policy.max_processes==128
        assert (request.snapshot.root/'renderer.jar').read_bytes()==jar.read_bytes()
        assert (request.snapshot.root/'diagram.puml').read_text()=='@startuml\n@enduml\n'
        assert '-DPLANTUML_SECURITY_PROFILE=SANDBOX' in request.command
        return observation
    context=WorkflowContext.for_cli(('external_execution',))
    if status=='COMPLETED' and exit_code==0 and policy=='ENFORCED' and not timed_out and not truncated:
        svg,raw=rendering.render('@startuml\n@enduml\n',b'{}',context,executor=SimpleNamespace(execute=execute))
        assert svg and raw['status']=='COMPLETED'
    else:
        with pytest.raises(RenderingFailure):
            rendering.render('@startuml\n@enduml\n',b'{}',context,executor=SimpleNamespace(execute=execute))


def test_renderer_never_runs_tampered_or_nonregular_jar(inputs,monkeypatch):
    import pipeline.diagramming.render as rendering
    jar=inputs/'bad.jar';jar.write_bytes(b'not the pinned renderer')
    monkeypatch.setenv('FORMALSPECGEN_PLANTUML_JAR',str(jar))
    context=WorkflowContext.for_cli(('external_execution',))
    executor=SimpleNamespace(execute=lambda *a:pytest.fail('executed untrusted jar'))
    with pytest.raises(ValueError,match='identity'):
        rendering.render('',b'{}',context,executor=executor)
    jar.unlink();__import__('os').mkfifo(jar)
    with pytest.raises(ValueError,match='regular'):
        rendering.render('',b'{}',context,executor=executor)


def test_missing_java_and_invalid_renderer_svg_are_not_success(inputs,monkeypatch):
    import pipeline.diagramming.render as rendering
    jar=inputs/'renderer.jar';jar.write_bytes(b'tiny fixture')
    monkeypatch.setenv('FORMALSPECGEN_PLANTUML_JAR',str(jar))
    monkeypatch.setattr(rendering,'PLANTUML_SHA256',hashlib.sha256(jar.read_bytes()).hexdigest())
    context=WorkflowContext.for_cli(('external_execution',))
    original=rendering.shutil.which
    monkeypatch.setattr(rendering.shutil,'which',lambda _:None)
    with pytest.raises(ValueError,match='Java is unavailable'):
        rendering.render('',b'{}',context)
    monkeypatch.setattr(rendering.shutil,'which',original)
    for output in ('Syntax Error','<invalid',SVG.replace('<text','<script').replace('</text>','</script>')):
        observation=SimpleNamespace(status='COMPLETED',exit_code=0,policy_compliance='ENFORCED',timed_out=False,
            output_truncated=False,output=output,as_dict=lambda:{'output':output})
        with pytest.raises(RenderingFailure):
            rendering.render('',b'{}',context,executor=SimpleNamespace(execute=lambda _:observation))


def test_local_server_reuses_session_authentication_without_provider(inputs,monkeypatch):
    import urllib.request
    files=inputs/'web';files.mkdir()
    for name in ('index.html','design.js','design.css'):(files/name).write_text('fixture')
    monkeypatch.setattr(design_studio,'WEB',files)
    monkeypatch.setattr(design_studio.db_studio,'assets',lambda _: {'/':files/'index.html'})
    server,url=design_studio.make_server()
    try:
        assert server.server_address[0]=='127.0.0.1'
        assert url.startswith('http://127.0.0.1:')
    finally:server.server_close()
    for view in ('class','erd','state'):
        assert design_studio.example(view)
    with pytest.raises(ValueError):design_studio.example('unsupported')


def test_model_schema_rejects_invalid_initial_flags(inputs):
    state=mcp_server.diagram_workflow('generate','state.json','state')['result']['diagram']
    state['nodes'][0]['initial']=False
    with pytest.raises(ValueError):Diagram.model_validate(state)
    graph=mcp_server.diagram_workflow('generate','model.json','erd')['result']['diagram']
    graph['nodes'][0]['initial']=True
    with pytest.raises(ValueError):Diagram.model_validate(graph)


def test_trace_requires_well_formed_identity_and_existing_element(inputs):
    for expected in (None,'invalid'):
        result=mcp_server.diagram_workflow('trace','model.json','class',element='n_'+'0'*64,expected_input_sha256=expected)
        assert not result['request_satisfied']
    digest=hashlib.sha256((inputs/'model.json').read_bytes()).hexdigest()
    result=mcp_server.diagram_workflow('trace','model.json','class',element='n_'+'0'*64,expected_input_sha256=digest)
    assert not result['request_satisfied'] and 'does not exist' in result['message']
