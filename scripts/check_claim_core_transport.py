"""Installed CLI/MCP decision and receipt equivalence; no source-path imports.

Run from a provisioned verifier environment with an operator-adopted core receipt.
--require-success makes unavailable isolation/verifiers fail the qualification gate.
"""
import argparse
from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import subprocess

import anyio
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_json(path):
    require(path.is_absolute() and path.resolve() == path, 'receipt path must be absolute without symlinks')
    with path.open('rb') as stream:
        data = stream.read(4 * 1024 * 1024 + 1)
    require(len(data) <= 4 * 1024 * 1024, 'receipt exceeds capture limit')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, 'duplicate receipt field')
            result[key] = value
        return result
    value = json.loads(data, object_pairs_hook=unique)
    require(isinstance(value, dict), 'receipt must be an object')
    return value, data


def check_receipt(result, expected, *, source, mode, interface):
    """Bind captured bytes to the independent request and returned decision.

    Integrity and consistency checks do not authenticate the producer or prove
    the observation truthful. Positive provisioned execution is a separate gate.
    """
    require(mode in ('parse', 'esc') and interface in ('cli', 'mcp'), 'unsupported acceptance request')
    satisfied = result.get('request_satisfied')
    require(type(satisfied) is bool, 'request_satisfied must be a boolean')
    expected_claim = 'DEDUCTIVE_PROOF' if mode == 'esc' and satisfied else 'NO_PROOF'
    require(result.get('claim') == expected_claim, 'unexpected claim for requested mode')
    require(result.get('mode') == mode and result.get('source') == str(source), 'result request mismatch')
    require(result.get('tool') == 'openjml' and result.get('language') == 'java', 'unexpected verifier route')
    if satisfied:
        require(result.get('status') in ({'PARSED', 'VERIFIED'} if mode == 'parse' else {'VERIFIED'}),
                'successful result has an invalid status')
        require(result.get('tool_completed') is True and result.get('evidence_consistent') is True,
                'successful result has incomplete or inconsistent evidence')
        require(type(result.get('tool_exit_code')) is int and result['tool_exit_code'] == 0
                and type(result.get('exit_code')) is int and result['exit_code'] == 0,
                'successful result has a failed tool exit')
        require(result.get('dropped_obligations') is False and result.get('obligations_complete') is not False
                and result.get('contradictions') == [], 'successful fixture has negative evidence')
    core = result['claim_core']
    require(core.get('schema') == 'formalspecgen-claim-core-provenance-v1', 'unsupported core provenance')
    require(core.get('execution_mode') == 'QUALIFIED_NATIVE_CROSSCHECKED', 'native core not qualified')
    for key in ('core_revision', 'wheel_sha256', 'qualification_sha256',
                'deployment_receipt_sha256', 'qualification_run_id'):
        require(core.get(key) == expected[key], 'core identity mismatch: ' + key)
    require(core.get('required_native') is True and core.get('required_qualification') is True,
            'qualified-native requirement was not enforced')
    require(type(core.get('policy_schema')) is int and core['policy_schema'] == 1,
            'unsupported native policy schema')
    require(core.get('qualification') == 'OPERATOR_ACCEPTED_PAYLOAD_MATCH'
            and core.get('normalization_verified') is False, 'invalid qualification scope')
    require(core.get('workspace_root') == str(source.parent), 'native check used the wrong workspace')
    request = {'schema': 'formalspecgen-workflow-contract-v1', 'workflow': 'verify',
               'source': str(source), 'mode': mode, 'backend': 'prusti',
               'result_export': str(source.parent / (mode + '-cli.json')) if interface == 'cli' else None,
               'language': 'java', 'effective_backend': 'openjml'}
    envelope = result['workflow_result']
    require(envelope.get('schema') == 'formalspecgen-workflow-result-v1'
            and envelope.get('workflow') == 'verify' and envelope.get('interface') == interface,
            'result envelope mismatch')
    require(envelope.get('request') == request, 'result envelope request mismatch')
    require(envelope.get('workflow_status') == result['status'], 'result envelope status mismatch')
    require(envelope.get('verification') == {'claim': expected_claim, 'request_satisfied': satisfied},
            'result envelope decision mismatch')
    receipt = result['evidence']
    require(envelope.get('publication') == receipt, 'result envelope publication mismatch')
    require(receipt.get('publication_status') == 'COMMITTED', 'receipt was not committed')
    path = Path(receipt['manifest_path'])
    require(source.parent in path.parents, 'receipt is outside the test workspace')
    manifest, captured = read_json(path)
    require(sha(captured) == receipt.get('manifest_sha256'), 'manifest digest mismatch')
    require(manifest.get('schema') == 'formalspecgen-evidence-manifest-v1'
            and manifest.get('run_id') == receipt.get('run_id'), 'manifest identity mismatch')
    terminal = manifest['terminal']
    for key, value in {'claim': expected_claim, 'final_status': result['status'],
                       'claim_core': core, 'workflow_request': request}.items():
        require(terminal.get(key) == value, 'terminal binding mismatch: ' + key)
    require(terminal.get('request_satisfied') is satisfied, 'terminal decision mismatch')
    source_sha = sha(source.read_bytes())
    require(terminal.get('source_sha256') == source_sha, 'terminal source mismatch')
    observation, stages = result.get('execution'), result.get('execution_stages')
    require(terminal.get('execution_observation') == observation
            and terminal.get('execution_stages') == stages, 'terminal execution mismatch')
    snapshot = observation.get('snapshot_manifest_sha256') if isinstance(observation, dict) else None
    require(terminal.get('source_snapshot_manifest_sha256') == snapshot, 'terminal snapshot mismatch')
    require(terminal.get('effective_arguments') == (observation.get('command') if observation else None),
            'terminal effective arguments mismatch')
    if satisfied:
        require(isinstance(observation, dict) and stages and stages[-1] == observation,
                'successful result lacks retained execution')
        require(terminal.get('execution_policy_compliance') == 'ENFORCED'
                and observation.get('policy_compliance') == 'ENFORCED'
                and observation.get('enforced_policy') is not None,
                'successful result lacks enforced isolation')
        require('-' + mode in observation.get('command', []), 'execution used the wrong requested mode')
        require(observation['enforced_policy'].get('network') == 'denied', 'execution did not deny network')
        require(any(item.get('path') in {source.name, 'reviewed/' + source.name}
                    and item.get('sha256') == source_sha for item in observation.get('snapshot_files', [])),
                'execution does not bind the accepted source')
    artifacts = manifest.get('artifacts')
    require(isinstance(artifacts, list) and artifacts, 'missing artifact inventory')
    proofs, seen, previous = [], set(), None
    for index, item in enumerate(artifacts):
        relative = Path(item['path'])
        require(not relative.is_absolute() and len(relative.parts) == 1
                and relative.name == item['path'] and relative.name not in seen, 'unsafe artifact inventory')
        seen.add(relative.name)
        record, payload = read_json(path.parent / relative)
        require(sha(payload) == item.get('sha256') and type(item.get('size')) is int
                and len(payload) == item['size'], 'artifact digest or size mismatch')
        require(record.get('run_id') == manifest['run_id'], 'artifact run mismatch')
        if index == 0:
            require(record.get('schema') == 'formalspecgen-run-v1', 'missing run header')
        else:
            require(record.get('previous_artifact_sha256') == previous, 'artifact chain mismatch')
        previous = item['sha256']
        if record.get('state') == 'PROOF':
            proofs.append(record)
    require(len(proofs) == 1, 'expected exactly one proof decision')
    proof = proofs[0]
    require(proof.get('claim') == expected_claim and proof.get('status') == result['status'],
            'proof decision mismatch')
    details, evidence = proof['details'], proof['evidence']
    require(details.get('request_satisfied') is satisfied and details.get('mode') == mode
            and details.get('workflow_request') == request, 'proof request or satisfaction mismatch')
    for key, value in {'source_path': str(source), 'source_sha256': source_sha,
                       'source_snapshot_manifest_sha256': snapshot,
                       'claim_core': core, 'execution_observation': observation,
                       'execution_stages': stages, 'backend_exit_code': result['tool_exit_code'],
                       'raw_output_sha256': sha(result.get('output', '').encode('utf-8'))}.items():
        require(evidence.get(key) == value, 'proof evidence mismatch: ' + key)
    return receipt

async def run(args):
    workspace = args.workspace.resolve()
    workspace.mkdir(parents=True, exist_ok=True)
    source = workspace / 'ClaimCoreProbe.java'
    with source.open('x') as stream:
        stream.write('public class ClaimCoreProbe { public static int value() { return 1; } }\n')
    expected, deployment_bytes = read_json(args.qualification.resolve())
    expected["deployment_receipt_sha256"] = sha(deployment_bytes)
    if getattr(args, "expected_core_revision", None):
        require(expected.get("core_revision") == args.expected_core_revision, "wrong accepted core revision")
    env = dict(os.environ, FORMALSPECGEN_REQUIRE_QUALIFIED_CLAIM_CORE='1',
               FORMALSPECGEN_CLAIM_CORE_QUALIFICATION=str(args.qualification.resolve()))
    parameters = StdioServerParameters(command=str(args.python.absolute()),
        args=['-I', '-u', '-m', 'mcp_server'], cwd=str(workspace), env=env)
    rows = []
    async with stdio_client(parameters) as (read, write):
        async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=120)) as session:
            await session.initialize()
            for mode in ('parse', 'esc'):
                destination = workspace / (mode + '-cli.json')
                completed = subprocess.run([str(args.python), '-I', '-m', 'pipeline.cli',
                    'verify', str(source), '--mode', mode, '--json', str(destination)],
                    cwd=workspace, env=env, text=True, capture_output=True, timeout=180)
                (workspace / (mode + '-cli.log')).write_text(completed.stdout + completed.stderr)
                cli = json.loads(destination.read_bytes())
                response = await session.call_tool('verify_code', {'source': str(source), 'mode': mode})
                mcp = getattr(response, 'structuredContent', None)
                if mcp is None:
                    mcp = json.loads(next(item.text for item in response.content if hasattr(item, 'text')))
                (workspace / (mode + '-mcp.json')).write_text(json.dumps(mcp, indent=2) + '\n')
                for field in ('claim', 'request_satisfied', 'status', 'claim_core'):
                    require(cli[field] == mcp[field], "CLI/MCP decision mismatch: " + mode + "/" + field)
                require(completed.returncode == (0 if cli['request_satisfied'] else 1), "CLI exit mismatch")
                if not cli['request_satisfied']:
                    require(cli['claim'] == 'NO_PROOF', 'failed request claims proof')
                rows.append({'mode': mode, 'claim': cli['claim'],
                    'request_satisfied': cli['request_satisfied'],
                    'cli_receipt': check_receipt(cli, expected, source=source, mode=mode, interface="cli"),
                    'mcp_receipt': check_receipt(mcp, expected, source=source, mode=mode, interface="mcp")})
    successful = all(row['request_satisfied'] for row in rows)
    report = {'schema': 'formalspecgen-installed-claim-core-transport-v1',
              'cases': rows, 'core_revision': expected['core_revision'],
              'wheel_sha256': expected['wheel_sha256'],
              'positive_verifier_acceptance': successful,
              'production_deployed': False, 'normalization_verified': False}
    with args.output.open('x') as stream:
        stream.write(json.dumps(report, indent=2) + '\n')
    if args.require_success and not successful:
        raise RuntimeError('positive provisioned verifier acceptance is incomplete')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--python', type=Path, required=True)
    parser.add_argument('--workspace', type=Path, required=True)
    parser.add_argument('--qualification', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--require-success', action='store_true')
    parser.add_argument('--expected-core-revision')
    anyio.run(run, parser.parse_args())
