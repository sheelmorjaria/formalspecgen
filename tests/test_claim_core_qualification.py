"""Operator adoption binds wheel bytes; it does not authenticate a CI service."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import zipfile

import pytest

from pipeline import claim_core_qualification as q
from pipeline import verification_policy


def digest(value):
    return hashlib.sha256(value).hexdigest()


@pytest.fixture
def deployment(tmp_path):
    wheel = tmp_path / 'fsg_verified_claims-0.1.0-test.whl'
    payload = {'fsg_verified_claims/__init__.py': b'wrapper',
               'fsg_verified_claims/native.abi3.so': b'native',
               'fsg_verified_claims-0.1.0.dist-info/METADATA': b'metadata'}
    with zipfile.ZipFile(wheel, 'w') as archive:
        for name, data in payload.items():
            archive.writestr(name, data)
    report = {'schema': 'fsg-verified-core-qualification-v1',
              'ci_qualified': True, 'dirty_tracked_tree': False,
              'revision': 'a' * 40, 'run_id': '123',
              'artifact_sha256': {'artifacts/wheels/' + wheel.name: digest(wheel.read_bytes())}}
    raw = json.dumps(report).encode()
    receipt = q.materialize_deployment(raw, wheel,
        accepted_qualification_sha256=digest(raw), accepted_wheel_sha256=digest(wheel.read_bytes()))
    return wheel, report, raw, receipt, payload


def test_materialize_binds_every_payload(deployment):
    wheel, _, raw, receipt, payload = deployment
    assert receipt['wheel_sha256'] == digest(wheel.read_bytes())
    assert receipt['qualification_sha256'] == digest(raw)
    assert receipt['payload_sha256'] == {name: digest(data) for name, data in payload.items()}


@pytest.mark.parametrize('field,value', [('ci_qualified', False), ('dirty_tracked_tree', True),
    ('revision', 'short'), ('run_id', None), ('schema', 'future')])
def test_reject_unqualified_receipt(deployment, field, value):
    wheel, report, _, _, _ = deployment
    report[field] = value
    raw = json.dumps(report).encode()
    with pytest.raises(ValueError, match='unqualified'):
        q.materialize_deployment(raw, wheel, accepted_qualification_sha256=digest(raw),
                                accepted_wheel_sha256=digest(wheel.read_bytes()))


@pytest.mark.parametrize('which', ['qualification', 'wheel'])
def test_exact_acceptance_required(deployment, which):
    wheel, _, raw, _, _ = deployment
    with pytest.raises(ValueError, match='digest mismatch'):
        q.materialize_deployment(raw, wheel,
            accepted_qualification_sha256='0' * 64 if which == 'qualification' else digest(raw),
            accepted_wheel_sha256='0' * 64 if which == 'wheel' else digest(wheel.read_bytes()))


@pytest.mark.parametrize('name', ['../escape.so', '/absolute.so', 'other/module.py'])
def test_unsafe_wheel_payload_rejected(deployment, name):
    wheel, report, _, _, _ = deployment
    with zipfile.ZipFile(wheel, 'a') as archive:
        archive.writestr(name, b'bad')
    report['artifact_sha256']['artifacts/wheels/' + wheel.name] = digest(wheel.read_bytes())
    raw = json.dumps(report).encode()
    with pytest.raises(ValueError, match='unsafe|unexpected'):
        q.materialize_deployment(raw, wheel, accepted_qualification_sha256=digest(raw),
                                accepted_wheel_sha256=digest(wheel.read_bytes()))


def test_duplicate_json_rejected():
    with pytest.raises(ValueError, match='duplicate'):
        q._decode(b'{"schema":1,"schema":2}')


@pytest.mark.parametrize('kind', ['writable', 'symlink', 'oversized', 'directory'])
def test_identity_files_are_bounded_and_protected(tmp_path, kind):
    path = tmp_path / 'identity'
    path.write_bytes(b'identity')
    path.chmod(0o600)
    if kind == 'writable':
        path.chmod(0o666)
    elif kind == 'symlink':
        alias = tmp_path / 'alias'
        alias.symlink_to(path)
        path = alias
    elif kind == 'directory':
        path = tmp_path
    with pytest.raises(ValueError, match='operator-controlled|symlink|bounded'):
        q._read_file(path, limit=1 if kind == 'oversized' else 100)


@pytest.fixture
def installed(deployment, tmp_path, monkeypatch):
    _, _, _, receipt, payload = deployment
    prefix = tmp_path / 'installed'
    for name, data in payload.items():
        path = prefix / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o600)
    registered = list(payload)
    fake = SimpleNamespace(files=registered, locate_file=lambda name: prefix / name)
    monkeypatch.setattr(q.importlib.metadata, 'distribution', lambda name: fake)
    path = tmp_path / 'deployment.json'
    path.write_text(json.dumps(receipt))
    path.chmod(0o600)
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    return path, workspace, prefix, registered


def test_installed_identity_matches_and_is_recorded(installed):
    path, workspace, prefix, registered = installed
    identity, checked = q.verify_installed(path, workspace)
    assert identity['qualification'] == 'OPERATOR_ACCEPTED_PAYLOAD_MATCH'
    assert identity['deployment_receipt_sha256'] == digest(path.read_bytes())
    assert checked == {prefix / name for name in registered}


@pytest.mark.parametrize('change', ['tampered', 'missing', 'extra', 'workspace', 'receipt_workspace'])
def test_installed_payload_changes_rejected(installed, change):
    path, workspace, prefix, registered = installed
    if change == 'tampered':
        (prefix / registered[0]).write_bytes(b'changed')
    elif change == 'missing':
        registered.pop()
    elif change == 'extra':
        registered.append('fsg_verified_claims/unqualified.py')
    elif change == 'workspace':
        workspace = prefix
    elif change == 'receipt_workspace':
        workspace = path.parent
    with pytest.raises(ValueError):
        q.verify_installed(path, workspace)


def test_qualified_mode_never_falls_back_without_receipt(monkeypatch):
    monkeypatch.setenv('FORMALSPECGEN_REQUIRE_QUALIFIED_CLAIM_CORE', '1')
    monkeypatch.delenv('FORMALSPECGEN_CLAIM_CORE_QUALIFICATION', raising=False)
    result = verification_policy.decide_verification(tool='openjml', mode='esc', exit_code=0)
    assert result['claim'] == 'NO_PROOF' and not result['request_satisfied']
    assert result['claim_core']['execution_mode'] == 'REJECTED'
    assert result['claim_core']['required_qualification'] is True


@pytest.mark.parametrize('field,value', [('schema', 'future'), ('policy_schema', True),
    ('core_revision', 'short'), ('wheel_sha256', 'invalid'),
    ('qualification_sha256', 'invalid'), ('payload_sha256', {})])
def test_malformed_deployment_rejected(installed, field, value):
    path, workspace, _, _ = installed
    receipt = json.loads(path.read_bytes())
    receipt[field] = value
    path.write_text(json.dumps(receipt))
    with pytest.raises(ValueError):
        q.verify_installed(path, workspace)


def test_wheel_must_be_listed_in_accepted_qualification(deployment):
    wheel, report, _, _, _ = deployment
    report['artifact_sha256'] = {}
    raw = json.dumps(report).encode()
    with pytest.raises(ValueError, match='does not belong'):
        q.materialize_deployment(raw, wheel, accepted_qualification_sha256=digest(raw),
                                accepted_wheel_sha256=digest(wheel.read_bytes()))


def test_receipt_cannot_omit_native_payload(installed):
    path, workspace, _, _ = installed
    receipt = json.loads(path.read_bytes())
    receipt['payload_sha256'] = {name: value for name, value in receipt['payload_sha256'].items()
                                if not name.endswith('.so')}
    path.write_text(json.dumps(receipt))
    with pytest.raises(ValueError, match='unqualified code'):
        q.verify_installed(path, workspace)
