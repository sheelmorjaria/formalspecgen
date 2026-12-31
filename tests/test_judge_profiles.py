"""Explicit language binding without new proof authority or normalization changes."""

from dataclasses import FrozenInstanceError, replace
import hashlib
import itertools
import json
from pathlib import Path
from unittest.mock import patch

import pytest
import mcp_server
from pipeline import cli, judge_profiles as registry
from pipeline.judge_profiles import (
    PROFILES,
    canonical_language,
    registry_document,
    resolve_profile,
)
from pipeline.profile_policy import decide_profile_result
from pipeline.verification_policy import decide_result


LEGACY = [p for p in PROFILES if p.qualification == "LEGACY_POLICY_V1"]
PROPOSED = [p for p in PROFILES if p.qualification == "REGISTERED"]


def test_registry_versions_identity_and_no_readiness_authority():
    report = registry_document()
    identity = report.pop("registry_sha256")
    encoded = json.dumps(
        report,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode()
    assert identity == hashlib.sha256(encoded).hexdigest()
    assert report["schema"] == "formalspecgen-judge-registry-v1"
    assert report["profile_count"] == 29 and len(LEGACY) == 9 and len(PROPOSED) == 20
    assert (
        report["legacy_policy_schema"] == 1 and report["candidate_policy_schema"] == 2
    )
    assert report["candidate_policy_qualified"] is False
    assert all(
        p["readiness"]
        == p["installation"]
        == p["workflow_qualification"]
        == "NOT_ASSESSED"
        for p in report["profiles"]
    )
    assert all(
        not p["invocation_authorized"] and not p["normalization_verified"]
        for p in report["profiles"]
    )
    assert {p.maximum_claim for p in PROPOSED} == {"NO_PROOF"}
    assert all(
        p.obligation_accounting_required
        for p in PROPOSED
        if p.verification_method in ("deductive_verification", "bounded_model_checking")
    )
    # V1 deliberately permits unknown obligation completeness; do not advertise stricter policy.
    assert all(not p.obligation_accounting_required for p in LEGACY)
    assert registry_document()["registry_sha256"] == identity


@pytest.mark.parametrize("profile", PROFILES, ids=lambda p: p.profile_id)
def test_exact_profile_resolution_and_immutability(profile):
    assert (
        resolve_profile(
            language=profile.language,
            backend=profile.backend,
            mode=profile.mode,
            profile_id=profile.profile_id,
        )
        == profile
    )
    assert (
        resolve_profile(
            language=profile.language, backend=profile.backend, mode=profile.mode
        )
        == profile
    )
    with pytest.raises(FrozenInstanceError):
        profile.maximum_claim = "DEDUCTIVE_PROOF"


@pytest.mark.parametrize(
    "alias,target",
    [
        ("jml", "java"),
        ("c++", "cpp"),
        ("ada", "spark"),
        ("f*", "fstar"),
        ("c#", "csharp"),
    ],
)
def test_explicit_language_aliases(alias, target):
    assert canonical_language(alias) == target


@pytest.mark.parametrize(
    "language,backend,mode,profile_id",
    [
        ("python", "esbmc", "esc", None),
        ("cpp", "esbmc", "bounded", None),
        ("go", "openjml", "esc", None),
        ("python", "esbmc", "bounded", "cpp-esbmc-esc-v1"),
        ("cpp", "esbmc", "esc", "python-esbmc-bounded-v2"),
        ("PYTHON", "esbmc", "bounded", None),
        ("python", "ESBMC", "bounded", None),
        ("python", "esbmc", " esc", None),
        (None, "esbmc", "bounded", None),
        ("python", "esbmc", "bounded", "../policy"),
    ],
)
def test_mismatched_route_rejected(language, backend, mode, profile_id):
    decision = decide_profile_result(
        {"status": "VERIFIED", "exit_code": 0, "claim": "DEDUCTIVE_PROOF"},
        language=language,
        backend=backend,
        mode=mode,
        profile_id=profile_id,
    )
    assert decision["claim"] == "NO_PROOF" and not decision["request_satisfied"]
    assert decision["code"] == "PROFILE_REJECTED"


@pytest.mark.parametrize("profile", PROPOSED, ids=lambda p: p.profile_id)
def test_every_unqualified_profile_rejects_even_complete_success(profile):
    with patch(
        "pipeline.verification_policy.decide_result",
        side_effect=AssertionError("v1 cannot classify new languages"),
    ):
        for status in ("VERIFIED", "PARSED", "STATIC_CHECKED"):
            result = decide_profile_result(
                {
                    "status": status,
                    "exit_code": 0,
                    "proved_goals": 10,
                    "total_goals": 10,
                    "obligations_complete": True,
                    "claim": "DEDUCTIVE_PROOF",
                },
                language=profile.language,
                backend=profile.backend,
                mode=profile.mode,
            )
            assert (
                result["code"] == "PROFILE_NOT_QUALIFIED"
                and result["claim"] == "NO_PROOF"
            )
            assert (
                not result["request_satisfied"] and not result["invocation_authorized"]
            )
            assert result["decision_policy_schema"] == 2


@pytest.mark.parametrize("profile", LEGACY, ids=lambda p: p.profile_id)
def test_legacy_policy_is_unchanged_over_observation_grid(profile):
    for exit_code, status, complete, dropped in itertools.product(
        (0, 1),
        ("VERIFIED", "PARSED", "STATIC_CHECKED", "VERIFY_FAILED"),
        (None, True, False),
        (False, True),
    ):
        raw = {
            "exit_code": exit_code,
            "status": status,
            "obligations_complete": complete,
            "dropped_obligations": dropped,
        }
        old = decide_result(raw, tool=profile.backend, mode=profile.mode)
        new = decide_profile_result(
            raw, language=profile.language, backend=profile.backend, mode=profile.mode
        )
        assert all(new[k] == v for k, v in old.items())
        assert new["claim"] in ("NO_PROOF", profile.maximum_claim)
        assert (
            new["decision_policy_schema"] == 1 and not new["profile_boundary_verified"]
        )


def test_esbmc_cannot_carry_cpp_claim_into_python():
    success = {
        "status": "VERIFIED",
        "exit_code": 0,
        "obligations_complete": True,
        "proved_goals": 1,
        "total_goals": 1,
    }
    cpp = decide_profile_result(success, language="cpp", backend="esbmc", mode="esc")
    python = decide_profile_result(
        success, language="python", backend="esbmc", mode="bounded"
    )
    wrong_mode = decide_profile_result(
        success, language="python", backend="esbmc", mode="esc"
    )
    assert cpp["claim"] == "BOUNDED_CPP_PROOF"
    assert python["claim"] == wrong_mode["claim"] == "NO_PROOF"
    assert not python["request_satisfied"] and not wrong_mode["request_satisfied"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("language", "python"),
        ("tool", "esbmc"),
        ("backend", "esbmc"),
        ("mode", "bounded"),
        ("profile_id", "python-esbmc-bounded-v2"),
    ],
)
def test_conflicting_observation_identity_fails_before_classifier(field, value):
    with patch(
        "pipeline.verification_policy.decide_result",
        side_effect=AssertionError("mismatched observations"),
    ):
        decision = decide_profile_result(
            {"status": "VERIFIED", "exit_code": 0, field: value},
            language="java",
            backend="openjml",
            mode="esc",
        )
    assert decision["code"] == "PROFILE_REJECTED" and decision["claim"] == "NO_PROOF"
    assert field in decision["message"]


def test_legacy_raw_normalization_quirk_is_not_silently_changed():
    # Deliberately retained v1 behavior. Normalization verification is separate work.
    for value, expected in [
        (False, "NO_PROOF"),
        ("false", "DEDUCTIVE_PROOF"),
        (0, "DEDUCTIVE_PROOF"),
        (None, "DEDUCTIVE_PROOF"),
    ]:
        decision = decide_profile_result(
            {"status": "VERIFIED", "exit_code": 0, "obligations_complete": value},
            language="java",
            backend="openjml",
            mode="esc",
        )
        assert decision["claim"] == expected
    assert decide_profile_result(
        {"status": "VERIFIED", "exit_code": 0, "language": "jml"},
        language="jml",
        backend="openjml",
        mode="esc",
    )["request_satisfied"]


@pytest.mark.parametrize(
    "changes",
    [
        {"qualification": "QUALIFIED"},
        {"maximum_claim": "DEDUCTIVE_PROOF"},
        {"decision_policy_schema": True},
        {"decision_policy_schema": 1},
        {"profile_id": "../run"},
        {"scope": ""},
        {"documentation_url": "http://example.com"},
        {"obligation_accounting_required": 1},
        {"verification_method": "test-and-proof"},
    ],
)
def test_untrusted_profile_metadata_cannot_grant_claims(changes):
    with pytest.raises(ValueError):
        replace(PROPOSED[0], **changes)


def test_legacy_declarations_cannot_be_transplanted_or_strengthened():
    for changes in (
        {"language": "python"},
        {"decision_policy_schema": 2},
        {"obligation_accounting_required": True},
        {"verification_method": "runtime_testing"},
    ):
        with pytest.raises(ValueError):
            replace(LEGACY[0], **changes)


def test_duplicate_ids_and_routes_fail_closed(monkeypatch):
    monkeypatch.setattr(registry, "PROFILES", (*PROFILES, PROFILES[0]))
    with pytest.raises(ValueError):
        registry_document()
    with pytest.raises(ValueError):
        resolve_profile(
            language=PROFILES[0].language,
            backend=PROFILES[0].backend,
            mode=PROFILES[0].mode,
        )


def test_malformed_observations_and_ceiling_disagreement():
    for raw in ([], None, {"exit_code": "invalid"}, {"exit_code": float("inf")}):
        assert (
            decide_profile_result(raw, language="java", backend="openjml", mode="esc")[
                "claim"
            ]
            == "NO_PROOF"
        )
    with patch(
        "pipeline.verification_policy.decide_result",
        return_value={"claim": "BOUNDED_CPP_PROOF"},
    ):
        result = decide_profile_result(
            {"exit_code": 0}, language="java", backend="openjml", mode="esc"
        )
        assert result["code"] == "PROFILE_REJECTED" and not result["request_satisfied"]


def test_discovery_cli_mcp_and_no_effects(capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    # Caller policy files never become registration or qualification authority.
    (tmp_path / "judge_profiles.json").write_text('{"qualification":"QUALIFIED"}')
    with (
        patch("subprocess.run", side_effect=AssertionError("no probes")),
        patch.object(
            Path, "read_bytes", side_effect=AssertionError("no workspace input")
        ),
    ):
        remote = mcp_server.describe_capabilities("verify")
        assert remote["judge_registry"] == registry_document()
        assert remote["mcp_admission"]["granted_effects"] == []
        assert cli.main(["capabilities", "verify", "--json", "-"]) == 0
    assert json.loads(capsys.readouterr().out)["result"] == {
        k: v for k, v in remote.items() if k != "mcp_admission"
    }
    assert not remote["judge_registry"]["invocation_authorized"]


def test_current_production_dispatch_still_rejects_new_languages(tmp_path):
    from pipeline.workflow_contracts import (
        VerificationWorkflowRequest,
        WorkflowContext,
        WorkflowInterface,
    )
    from pipeline.workflow_services import run_verification

    for suffix in ("py", "dfy", "gobra", "adb"):
        request = VerificationWorkflowRequest(str(tmp_path / ("sample." + suffix)))
        context = WorkflowContext.for_cli(
            request.required_effects(WorkflowInterface.CLI), workspace_root=tmp_path
        )
        result = run_verification(
            request,
            context,
            execute=lambda *a, **kw: pytest.fail("unadmitted execution"),
        )
        assert result.payload["status"] == "UNSUPPORTED_LANGUAGE"
        assert (
            not result.payload["request_satisfied"]
            and result.payload["claim"] == "NO_PROOF"
        )


def test_consistently_renamed_profiles_still_cannot_escape_policy():
    base = LEGACY[0]
    with pytest.raises(ValueError, match="frozen v1"):
        replace(base, language="python", profile_id="python-openjml-esc-v1")
    with pytest.raises(ValueError, match="frozen v1"):
        replace(base, decision_policy_schema=2, profile_id="java-openjml-esc-v2")
    with pytest.raises(ValueError, match="cannot grant"):
        replace(PROPOSED[0], decision_policy_schema=1, profile_id="dafny-dafny-esc-v1")
    with pytest.raises(ValueError):
        replace(base, verification_method=[])
