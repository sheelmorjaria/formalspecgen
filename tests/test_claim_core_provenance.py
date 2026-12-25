"""Same decision provenance survives CLI/MCP receipt publication."""
import json
from pathlib import Path
from unittest.mock import patch

from pipeline import cli, verification_policy
from pipeline.isolated_verification import IsolatedVerificationResult
from pipeline.verify import VerificationExecutionResult
import mcp_server


def test_cli_and_mcp_publish_identical_core_identity(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('FORMALSPECGEN_REQUIRE_QUALIFIED_CLAIM_CORE', '1')
    identity = {'schema': 'formalspecgen-claim-core-provenance-v1',
                'execution_mode': 'QUALIFIED_NATIVE_CROSSCHECKED',
                'core_revision': 'a' * 40, 'wheel_sha256': 'b' * 64,
                'normalization_verified': False}

    def observed(**kwargs):
        kwargs['provenance'].update(identity)
        return 'DEDUCTIVE_PROOF', True

    monkeypatch.setattr(verification_policy, 'native_decision', observed)
    source = tmp_path / 'Probe.java'
    source.write_text('public class Probe {}\n')
    export = tmp_path / 'cli.json'
    raw = IsolatedVerificationResult({'status': 'VERIFIED', 'exit_code': 0, 'output': 'fixture'})
    with patch.object(cli, 'execute_isolated_verification', return_value=raw):
        assert cli.main(['verify', str(source), '--json', str(export)]) == 0
    cli_result = json.loads(export.read_text())
    with patch('mcp_server.verify_detailed', return_value=VerificationExecutionResult(0, 'fixture', None)):
        mcp_result = mcp_server.verify_code(str(source))
    for result in (cli_result, mcp_result):
        assert result['claim'] == 'DEDUCTIVE_PROOF'
        assert result['claim_core'] == identity
        manifest = json.loads(Path(result['evidence']['manifest_path']).read_text())
        assert manifest['terminal']['claim_core'] == identity
        artifact = Path(result['evidence']['manifest_path']).parent / next(item['path'] for item in manifest['artifacts'] if item['path'].endswith('-proof.json'))
        assert json.loads(artifact.read_text())['evidence']['claim_core'] == identity


def test_qualified_cli_publication_failure_is_no_proof(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('FORMALSPECGEN_REQUIRE_QUALIFIED_CLAIM_CORE', '1')
    source = tmp_path / 'Probe.java'
    source.write_text('public class Probe {}\n')
    export = tmp_path / 'result.json'
    with patch.object(cli, 'execute_isolated_verification', return_value=IsolatedVerificationResult(
            {'status': 'VERIFIED', 'exit_code': 0, 'output': 'fixture'})), patch(
            'pipeline.verification_evidence.publish_verification_evidence', side_effect=OSError('unavailable')):
        assert cli.main(['verify', str(source), '--json', str(export)]) == 1
    result = json.loads(export.read_text())
    assert result['status'] == 'EVIDENCE_PUBLICATION_FAILED'
    assert result['claim'] == 'NO_PROOF' and not result['request_satisfied']


# Keep this inherited normalization contract separate from policy strengthening.
import pytest


@pytest.mark.parametrize('value', [None, False, True, 'false', 'true', 0, 1, [], {}])
def test_raw_completeness_preserves_existing_python_policy(monkeypatch, value):
    monkeypatch.setattr(verification_policy, 'native_decision', lambda **kwargs: None)
    result = verification_policy.decide_result(
        {'status': 'VERIFIED', 'exit_code': 0, 'obligations_complete': value},
        tool='openjml', mode='esc')
    assert result['claim'] == ('NO_PROOF' if value is False else 'DEDUCTIVE_PROOF')


def test_absent_completeness_remains_unknown(monkeypatch):
    monkeypatch.setattr(verification_policy, 'native_decision', lambda **kwargs: None)
    result = verification_policy.decide_result({'status': 'VERIFIED', 'exit_code': 0},
                                              tool='openjml', mode='esc')
    assert result['claim'] == 'DEDUCTIVE_PROOF'
    assert result['obligations_complete'] is None
