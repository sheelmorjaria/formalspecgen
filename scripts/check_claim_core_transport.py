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


def check_receipt(result, expected):
    core = result['claim_core']
    assert core['execution_mode'] == 'QUALIFIED_NATIVE_CROSSCHECKED'
    for key in ('core_revision', 'wheel_sha256', 'qualification_sha256'):
        assert core[key] == expected[key], key
    assert core['normalization_verified'] is False
    receipt = result['evidence']
    path = Path(receipt['manifest_path'])
    assert sha(path.read_bytes()) == receipt['manifest_sha256']
    manifest = json.loads(path.read_bytes())
    assert manifest['terminal']['claim_core'] == core
    proof = None
    for item in manifest['artifacts']:
        payload = (path.parent / item['path']).read_bytes()
        assert sha(payload) == item['sha256']
        record = json.loads(payload)
        if record.get('state') == 'PROOF':
            proof = record
    assert proof is not None and proof['evidence']['claim_core'] == core
    return receipt


async def run(args):
    workspace = args.workspace.resolve()
    workspace.mkdir(parents=True, exist_ok=True)
    source = workspace / 'ClaimCoreProbe.java'
    with source.open('x') as stream:
        stream.write('public class ClaimCoreProbe { public static int value() { return 1; } }\n')
    expected = json.loads(args.qualification.read_bytes())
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
                    assert cli[field] == mcp[field], (mode, field)
                assert completed.returncode == (0 if cli['request_satisfied'] else 1)
                if not cli['request_satisfied']:
                    assert cli['claim'] == 'NO_PROOF'
                rows.append({'mode': mode, 'claim': cli['claim'],
                    'request_satisfied': cli['request_satisfied'],
                    'cli_receipt': check_receipt(cli, expected),
                    'mcp_receipt': check_receipt(mcp, expected)})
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
    anyio.run(run, parser.parse_args())
