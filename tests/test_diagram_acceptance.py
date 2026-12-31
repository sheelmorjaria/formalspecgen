"""Mandatory provisioned CLI/MCP rendering with captured immutable artifacts."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from pipeline import db_model


def test_real_diagram_cli_mcp_rendering(tmp_path):
    if os.getenv('FORMALSPECGEN_REQUIRE_SANDBOX_ACCEPTANCE')!='1':
        pytest.skip('requires a provisioned strict sandbox and pinned PlantUML')
    python=os.environ.get('FORMALSPECGEN_PROMOTION_ACCEPTANCE_PYTHON',sys.executable)
    server=os.environ.get('FORMALSPECGEN_PROMOTION_ACCEPTANCE_SERVER',str(Path(__file__).resolve().parents[1]/'mcp_server.py'))
    workspace=tmp_path/'workspace';workspace.mkdir()
    (workspace/'model.json').write_text(json.dumps(db_model.example()))
    from pipeline.requirements.example import example
    (workspace/'requirements.json').write_text(example().model_dump_json())
    (workspace/'state.json').write_bytes((Path(__file__).resolve().parents[1]/'domains/v2/inventory.json').read_bytes())
    environment={k:v for k,v in os.environ.items() if k not in {'PYTHONPATH','PYTHONHOME'}}
    environment.update(FORMALSPECGEN_MCP_OUTPUT_ROOT='output',FORMALSPECGEN_MCP_STRICT_JAVA_ONLY='1')
    evidence=Path(os.environ.get('FORMALSPECGEN_DIAGRAM_ACCEPTANCE_DIR',str(tmp_path/'evidence')))
    evidence.mkdir(parents=True,exist_ok=True)
    cases=[]
    def check(result,interface,view):
        assert result['request_satisfied'] and result['claim']=='NO_PROOF',result
        observation=result['result']['rendering']
        assert observation['status']=='COMPLETED' and observation['exit_code']==0
        assert observation['policy_compliance']=='ENFORCED' and not observation['output_truncated']
        assert result['result']['diagram']['review']=='NOT_AUTHENTICATED'
        artifacts={}
        for name,record in result['publication']['artifacts'].items():
            content=Path(record['path']).read_bytes()
            assert hashlib.sha256(content).hexdigest()==record['sha256']
            target=evidence/(interface+'-'+view)/name;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(content)
            artifacts[str(target.relative_to(evidence))]=record['sha256']
        assert any(name.endswith('.svg') for name in artifacts)
        cases.append({'interface':interface,'view':view,'result':result,'artifacts':artifacts})
    async def run():
        from mcp import ClientSession,StdioServerParameters
        from mcp.client.stdio import stdio_client
        async with stdio_client(StdioServerParameters(command=python,args=['-u',server],env=environment,cwd=str(workspace))) as (reader,writer):
            async with ClientSession(reader,writer) as session:
                await session.initialize()
                for view,source in [('class','model.json'),('erd','model.json'),('state','state.json'),('usecase','requirements.json'),('activity','requirements.json'),('sequence','requirements.json')]:
                    request={'operation':'render','source':source,'view':view,'publish':True}
                    selector=['--use-case','UC-RESERVE'] if view in ('activity','sequence') else []
                    if selector:request['use_case']='UC-RESERVE'
                    remote=await session.call_tool('diagram_workflow',request)
                    assert not remote.isError,remote
                    value=json.loads(remote.content[0].text);check(value,'mcp',view)
                    proc=subprocess.run([python,'-m','pipeline.cli','diagram','render',source,'--view',view,*selector,'--publish','--json','-'],
                        cwd=workspace,env=environment,capture_output=True,text=True,timeout=90)
                    assert proc.returncode==0,proc.stdout+proc.stderr
                    local=json.loads(proc.stdout)['result'];check(local,'cli',view)
                    assert local['result']['diagram']==value['result']['diagram']
                    assert local['result']['plantuml']==value['result']['plantuml']
    asyncio.run(run())
    revision=subprocess.check_output(['git','rev-parse','HEAD'],text=True,cwd=Path(__file__).resolve().parents[1]).strip()
    (evidence/'acceptance.json').write_text(json.dumps({'schema':'formalspecgen-diagram-acceptance-v1',
        'revision':revision,'tree':subprocess.check_output(['git','rev-parse','HEAD^{tree}'],text=True,cwd=Path(__file__).resolve().parents[1]).strip(),
        'working_tree_clean':not bool(subprocess.check_output(['git','status','--porcelain'],text=True,cwd=Path(__file__).resolve().parents[1]).strip()),'claim':'NO_PROOF','scope':'model-derived-views-and-isolated-rendering','cases':cases},indent=2)+'\n')
