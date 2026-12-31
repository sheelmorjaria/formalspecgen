"""Deployment boundaries use the workflow workspace independently of launch CWD."""
import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from pipeline import claim_core, cli, verification_policy
from pipeline.isolated_verification import IsolatedVerificationResult
from pipeline.workflow_contracts import VerificationWorkflowRequest, WorkflowContext, WorkflowInterface
from pipeline.workflow_services import run_java_verification, run_verification


def test_native_rejects_receipt_inside_explicit_workspace(tmp_path, monkeypatch):
    workspace = tmp_path / 'source'
    workspace.mkdir()
    outside = tmp_path / 'operator'
    outside.mkdir()
    monkeypatch.chdir(outside)
    receipt = workspace / 'deployment.json'
    receipt.write_text('{}')
    monkeypatch.setenv('FORMALSPECGEN_CLAIM_CORE_QUALIFICATION', str(receipt))
    with pytest.raises(ValueError, match='outside the workspace'):
        claim_core.native_decision(tool='openjml', mode='esc', status='VERIFIED', completeness=None,
            completed=True, dropped=False, consistent=True, prior_allows=True, backend_no_proof=False,
            workspace_root=workspace)


@pytest.mark.parametrize('entry', ['cli', 'service', 'java-service'])
def test_workflow_forwards_workspace_not_launch_directory(tmp_path, monkeypatch, entry):
    workspace = tmp_path / 'source'
    workspace.mkdir()
    outside = tmp_path / 'operator'
    outside.mkdir()
    monkeypatch.chdir(outside)
    source = workspace / 'Probe.java'
    source.write_text('class Probe {}')
    monkeypatch.setenv('FORMALSPECGEN_CLAIM_CORE_QUALIFICATION', str(workspace / 'deployment.json'))
    observed = []
    def verify(path, root):
        observed.append(root)
        raise ValueError('reject synthetic deployment')
    monkeypatch.setattr(claim_core, 'verify_installed', verify)
    raw = IsolatedVerificationResult({'status': 'VERIFIED', 'exit_code': 0, 'output': ''})
    if entry == 'cli':
        target = outside / 'result.json'
        with patch.object(cli, 'execute_isolated_verification', return_value=raw):
            assert cli.main(['verify', str(source), '--json', str(target)]) == 1
        result = json.loads(target.read_bytes())
    else:
        request = VerificationWorkflowRequest(str(source))
        context = WorkflowContext.for_cli(request.required_effects(WorkflowInterface.CLI), workspace_root=workspace)
        if entry == 'service':
            result = run_verification(request, context, execute=lambda *args, **kwargs: raw).payload
        else:
            detailed = SimpleNamespace(exit_code=0, output='')
            result = run_java_verification(request, context, lambda *args: detailed).payload
    assert observed == [workspace]
    assert result['claim'] == 'NO_PROOF' and result['request_satisfied'] is False
    assert result['claim_core']['workspace_root'] == str(workspace)
