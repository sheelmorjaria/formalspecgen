"""Adversarial receipt consistency checks use synthetic, rehashed ledger fixtures."""
import copy
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from pipeline.verification_evidence import publish_verification_evidence
from pipeline.workflow_contracts import (
    FixedEffectAuthority, VerificationWorkflowRequest, WorkflowContext,
    WorkflowInterface, bind_workflow_result,
)
from scripts.check_claim_core_transport import check_receipt


def sha(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture(params=['parse', 'esc'])
def receipt_case(tmp_path, request):
    mode = request.param
    source = tmp_path / 'ClaimCoreProbe.java'
    source.write_text('public class ClaimCoreProbe {}\n')
    workflow = VerificationWorkflowRequest(str(source), mode=mode,
        result_export=str(tmp_path / (mode + '-cli.json')))
    effects = workflow.required_effects(WorkflowInterface.CLI, qualified_native=True)
    context = WorkflowContext.for_cli(effects, workspace_root=tmp_path)
    expected = {'core_revision': 'a' * 40, 'wheel_sha256': 'b' * 64,
                'qualification_sha256': 'c' * 64, 'deployment_receipt_sha256': 'd' * 64,
                'qualification_run_id': '123'}
    core = dict(expected, schema='formalspecgen-claim-core-provenance-v1',
        execution_mode='QUALIFIED_NATIVE_CROSSCHECKED', required_native=True,
        required_qualification=True, policy_schema=1, normalization_verified=False,
        workspace_root=str(tmp_path), qualification='OPERATOR_ACCEPTED_PAYLOAD_MATCH')
    observation = {'policy_compliance': 'ENFORCED', 'enforced_policy': {'network': 'denied'}, 'command': ['/fixture/openjml', '-' + mode],
        'snapshot_manifest_sha256': 'e' * 64,
        'snapshot_files': [{'path': source.name, 'sha256': sha(source.read_bytes()),
                            'size': source.stat().st_size}]}
    observed = SimpleNamespace(as_dict=lambda: copy.deepcopy(observation))
    detailed = SimpleNamespace(exit_code=0, output='', observation=observed, observations=(observed,))
    result = dict(status='VERIFIED', verification='VERIFIED', request_satisfied=True,
        claim='DEDUCTIVE_PROOF' if mode == 'esc' else 'NO_PROOF', tool='openjml', mode=mode,
        source=str(source), language='java', tool_completed=True, evidence_consistent=True,
        tool_exit_code=0, exit_code=0, dropped_obligations=False, obligations_complete=None,
        contradictions=[], output='', claim_core=core, execution=observation,
        execution_stages=[observation])
    result['evidence'] = publish_verification_evidence(
        source, mode, detailed, result, None, context, workflow)
    result = bind_workflow_result(result, workflow, WorkflowInterface.CLI, context=context)
    return result, expected, source, mode


def validate(case):
    result, expected, source, mode = case
    return check_receipt(result, expected, source=source, mode=mode, interface='cli')


def rewrite(case, *, terminal=None, proof=None):
    """Recompute all affected hashes so integrity alone cannot detect the mutation."""
    result = case[0]
    path = Path(result['evidence']['manifest_path'])
    manifest = json.loads(path.read_bytes())
    if terminal:
        terminal(manifest['terminal'])
    previous = None
    for index, item in enumerate(manifest['artifacts']):
        target = path.parent / item['path']
        value = json.loads(target.read_bytes())
        if value.get('state') == 'PROOF' and proof:
            proof(value)
        if index:
            value['previous_artifact_sha256'] = previous
        payload = json.dumps(value).encode()
        target.write_bytes(payload)
        item.update(size=len(payload), sha256=sha(payload))
        previous = item['sha256']
    path.write_text(json.dumps(manifest))
    result['evidence']['manifest_sha256'] = sha(path.read_bytes())
    result['workflow_result']['publication'] = copy.deepcopy(result['evidence'])


def test_consistent_receipt_accepted(receipt_case):
    assert validate(receipt_case)['publication_status'] == 'COMMITTED'


@pytest.mark.parametrize('field,value', [('claim', 'STATIC_CHECK'), ('request_satisfied', False),
    ('final_status', 'CONTRADICTORY'), ('source_sha256', '0' * 64)])
def test_rehashed_terminal_contradiction_rejected(receipt_case, field, value):
    rewrite(receipt_case, terminal=lambda terminal: terminal.update({field: value}))
    with pytest.raises(ValueError):
        validate(receipt_case)


@pytest.mark.parametrize('part,field,value', [('root', 'claim', 'STATIC_CHECK'),
    ('root', 'status', 'CONTRADICTORY'), ('details', 'request_satisfied', False),
    ('details', 'mode', 'check'), ('evidence', 'source_sha256', '0' * 64),
    ('evidence', 'backend_exit_code', 99), ('evidence', 'raw_output_sha256', '0' * 64)])
def test_rehashed_proof_contradiction_rejected(receipt_case, part, field, value):
    def mutate(proof):
        (proof if part == 'root' else proof[part])[field] = value
    rewrite(receipt_case, proof=mutate)
    with pytest.raises(ValueError):
        validate(receipt_case)


@pytest.mark.parametrize('field,value', [('required_native', False), ('required_qualification', False),
    ('policy_schema', True), ('normalization_verified', True), ('execution_mode', 'PYTHON_REFERENCE'),
    ('qualification', 'UNVERIFIED'), ('deployment_receipt_sha256', '0' * 64),
    ('qualification_run_id', 'wrong'), ('core_revision', '0' * 40),
    ('wheel_sha256', '0' * 64), ('qualification_sha256', '0' * 64), ('workspace_root', '/elsewhere')])
def test_self_consistent_but_wrong_provenance_rejected(receipt_case, field, value):
    receipt_case[0]['claim_core'][field] = value
    rewrite(receipt_case, terminal=lambda term: term.update(claim_core=receipt_case[0]['claim_core']),
            proof=lambda proof: proof['evidence'].update(claim_core=receipt_case[0]['claim_core']))
    with pytest.raises(ValueError):
        validate(receipt_case)


def test_self_consistent_unenforced_success_rejected(receipt_case):
    result = receipt_case[0]
    result['execution']['policy_compliance'] = 'NOT_ENFORCED'
    def terminal(term):
        term.update(execution_policy_compliance='NOT_ENFORCED', execution_observation=result['execution'],
                    execution_stages=result['execution_stages'])
    def proof(record):
        record['evidence'].update(execution_observation=result['execution'], execution_stages=result['execution_stages'])
    rewrite(receipt_case, terminal=terminal, proof=proof)
    with pytest.raises(ValueError, match='isolation'):
        validate(receipt_case)


def test_wrong_mode_claim_rejected_even_when_records_match(receipt_case):
    result = receipt_case[0]
    claim = 'NO_PROOF' if receipt_case[3] == 'esc' else 'DEDUCTIVE_PROOF'
    result['claim'] = claim
    result['workflow_result']['verification']['claim'] = claim
    rewrite(receipt_case, terminal=lambda term: term.update(claim=claim),
            proof=lambda proof: proof.update(claim=claim))
    with pytest.raises(ValueError, match='unexpected claim'):
        validate(receipt_case)


def test_artifact_traversal_rejected(receipt_case):
    result = receipt_case[0]
    path = Path(result['evidence']['manifest_path'])
    manifest = json.loads(path.read_bytes())
    manifest['artifacts'][0]['path'] = '../escape.json'
    path.write_text(json.dumps(manifest))
    result['evidence']['manifest_sha256'] = sha(path.read_bytes())
    result['workflow_result']['publication'] = copy.deepcopy(result['evidence'])
    with pytest.raises(ValueError, match='unsafe artifact'):
        validate(receipt_case)


@pytest.mark.parametrize('field', ['workflow_status', 'publication'])
def test_result_envelope_cannot_disagree(receipt_case, field):
    receipt_case[0]['workflow_result'][field] = 'contradictory'
    with pytest.raises(ValueError, match='result envelope'):
        validate(receipt_case)


def test_execution_must_match_requested_mode(receipt_case):
    result = receipt_case[0]
    result['execution']['command'] = ['/fixture/openjml', '-check']
    rewrite(receipt_case,
        terminal=lambda term: term.update(execution_observation=result['execution'],
            execution_stages=result['execution_stages'], effective_arguments=result['execution']['command']),
        proof=lambda record: record['evidence'].update(execution_observation=result['execution'],
            execution_stages=result['execution_stages']))
    with pytest.raises(ValueError, match='requested mode'):
        validate(receipt_case)
