"""Contracts for the unproved optional native ABI boundary and fail-closed use."""
import sys
from types import SimpleNamespace

import pytest

from pipeline import claim_core, verification_policy


def arguments(**updates):
    return dict(tool="openjml", mode="esc", status="VERIFIED", completeness=None,
                completed=True, dropped=False, consistent=True, prior_allows=True,
                backend_no_proof=False, **updates)


def test_python_only_installation(monkeypatch):
    monkeypatch.setitem(sys.modules, "fsg_verified_claims", None)
    monkeypatch.delenv("FORMALSPECGEN_REQUIRE_VERIFIED_CLAIM_CORE", raising=False)
    assert claim_core.native_decision(**arguments()) is None


def test_missing_required_core_fails_closed(monkeypatch):
    monkeypatch.setitem(sys.modules, "fsg_verified_claims", None)
    monkeypatch.setenv("FORMALSPECGEN_REQUIRE_VERIFIED_CLAIM_CORE", "1")
    result = verification_policy.decide_verification(tool="openjml", mode="esc", exit_code=0)
    assert result["claim"] == "NO_PROOF"
    assert not result["request_satisfied"] and not result["evidence_consistent"]


def test_missing_transitive_dependency_is_not_optional(monkeypatch):
    def broken(_):
        raise ModuleNotFoundError("missing dependency", name="other_dependency")
    monkeypatch.setattr(claim_core.importlib, "import_module", broken)
    with pytest.raises(ModuleNotFoundError):
        claim_core.native_decision(**arguments())


@pytest.mark.parametrize("schema", [True, 0, 2, "1", None])
def test_incompatible_schema_rejected(monkeypatch, schema):
    monkeypatch.setitem(sys.modules, "fsg_verified_claims", SimpleNamespace(POLICY_SCHEMA=schema))
    with pytest.raises(ValueError):
        claim_core.native_decision(**arguments())


@pytest.mark.parametrize("value", [None, [], (4,), (4, True, 0), (True, True), (-1, True),
                                   (5, True), (4, 1), ("4", True)])
def test_malformed_native_result_rejected(monkeypatch, value):
    monkeypatch.setitem(sys.modules, "fsg_verified_claims",
                        SimpleNamespace(POLICY_SCHEMA=1, decide_v1=lambda *args: value))
    with pytest.raises(ValueError):
        claim_core.native_decision(**arguments())


@pytest.mark.parametrize("complete, discriminator", [(None, 0), (True, 1), (False, 2)])
def test_argument_delivery(monkeypatch, complete, discriminator):
    observed = []
    def native(*args):
        observed.append(args)
        return 4, True
    monkeypatch.setitem(sys.modules, "fsg_verified_claims", SimpleNamespace(POLICY_SCHEMA=1, decide_v1=native))
    args = arguments()
    args["completeness"] = complete
    assert claim_core.native_decision(**args) == ("DEDUCTIVE_PROOF", True)
    assert observed == [(0, 0, 0, discriminator, True, False, True, True, False)]


def test_unknown_identifiers_use_other_discriminators(monkeypatch):
    observed = []
    def native(*args):
        observed.append(args)
        return 0, False
    monkeypatch.setitem(sys.modules, "fsg_verified_claims", SimpleNamespace(POLICY_SCHEMA=1, decide_v1=native))
    args = arguments()
    args.update(tool="unknown", mode="unknown", status="unknown")
    assert claim_core.native_decision(**args) == ("NO_PROOF", False)
    assert observed[0][:3] == (5, 4, 6)


def test_disagreement_blocks_claim(monkeypatch):
    monkeypatch.setattr(verification_policy, "native_decision", lambda **kwargs: ("STATIC_CHECK", True))
    result = verification_policy.decide_verification(tool="openjml", mode="esc", exit_code=0)
    assert result["claim"] == "NO_PROOF"
    assert not result["request_satisfied"] and not result["evidence_consistent"]
    assert result["contradictions"] == ["native claim policy unavailable, invalid, or inconsistent"]


def test_normalized_negative_evidence_reaches_core(monkeypatch):
    observed = []
    def native(**kwargs):
        observed.append(kwargs)
        return "NO_PROOF", False
    monkeypatch.setattr(verification_policy, "native_decision", native)
    result = verification_policy.decide_verification(tool="OPENJML", mode="ESC", exit_code=0,
        status="VERIFIED", proved_obligations=1, total_obligations=2,
        obligations_complete=True, output="Not yet supported feature", dropped_obligations=False)
    assert not result["request_satisfied"]
    assert observed[0]["status"] == "VACUOUS_VERIFIED"
    assert observed[0]["completeness"] is False
    assert observed[0]["consistent"] is False
    assert observed[0]["dropped"] is True


def test_qualified_import_rejects_shadow_before_loading(monkeypatch, tmp_path):
    monkeypatch.setenv('FORMALSPECGEN_CLAIM_CORE_QUALIFICATION', str(tmp_path / 'receipt'))
    monkeypatch.setattr(claim_core, 'verify_installed', lambda *args: ({}, {tmp_path / 'qualified.py'}))
    monkeypatch.setattr(claim_core.importlib.util, 'find_spec',
                        lambda name: SimpleNamespace(origin=str(tmp_path / 'shadow.py')))
    def unexpected(name):
        raise AssertionError('shadow wrapper must not execute')
    monkeypatch.setattr(claim_core.importlib, 'import_module', unexpected)
    with pytest.raises(ValueError, match='unqualified wrapper'):
        claim_core.native_decision(**arguments())


def test_qualified_native_origin_and_identity_are_bound(monkeypatch, tmp_path):
    wrapper, binary = tmp_path / '__init__.py', tmp_path / 'native.so'
    monkeypatch.setenv('FORMALSPECGEN_CLAIM_CORE_QUALIFICATION', str(tmp_path / 'receipt'))
    identity = {'core_revision': 'a' * 40, 'wheel_sha256': 'b' * 64}
    monkeypatch.setattr(claim_core, 'verify_installed', lambda *args: (identity, {wrapper, binary}))
    monkeypatch.setattr(claim_core.importlib.util, 'find_spec',
                        lambda name: SimpleNamespace(origin=str(wrapper)))
    def native(*args):
        return 4, True
    native.__module__ = 'fsg_verified_claims.native'
    core = SimpleNamespace(POLICY_SCHEMA=1, decide_v1=native, __file__=str(wrapper))
    monkeypatch.setitem(sys.modules, 'fsg_verified_claims', core)
    monkeypatch.setitem(sys.modules, 'fsg_verified_claims.native', SimpleNamespace(__file__=str(binary)))
    provenance = {}
    assert claim_core.native_decision(**arguments(), provenance=provenance) == ('DEDUCTIVE_PROOF', True)
    assert provenance['execution_mode'] == 'QUALIFIED_NATIVE_CROSSCHECKED'
    assert provenance['core_revision'] == 'a' * 40
    core.__file__ = str(tmp_path / 'wrong-wrapper.py')
    with pytest.raises(ValueError, match='loaded native module'):
        claim_core.native_decision(**arguments(), provenance=provenance)
    assert provenance['execution_mode'] == 'REJECTED'
