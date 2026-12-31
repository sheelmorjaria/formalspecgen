# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Opt-in profile boundary, not a verified v2 classifier or execution grant.

Existing production adapters still use verification_policy schema 1. Future
adapters may exercise this boundary diagnostically, but every schema 2 route
is rejected until separately qualified. Raw normalization is not changed.
"""

from .judge_profiles import canonical_language, registry_document, resolve_profile


def decide_profile_result(
    result, *, language, backend, mode, profile_id=None, workspace_root=None
):
    """Bind language/backend/mode before permitting legacy v1 classification.

    This API expects observations from a trusted adapter; it does not prove
    their source identity, sandbox enforcement, authenticity or completeness.
    It is not wired into production workflow dispatch in this milestone.
    """
    rejected = {
        "schema": "formalspecgen-profile-decision-v1",
        "status": "PROFILE_REJECTED",
        "verification": "PROFILE_REJECTED",
        "claim": "NO_PROOF",
        "request_satisfied": False,
        "invocation_authorized": False,
        "profile": None,
        "decision_policy_schema": None,
        "profile_boundary_verified": False,
        "normalization_verified": False,
        "registry_sha256": registry_document()["registry_sha256"],
    }
    try:
        profile = resolve_profile(
            language=language, backend=backend, mode=mode, profile_id=profile_id
        )
        if not isinstance(result, dict):
            raise ValueError("observations must be a result object")
        expected = {
            "language": profile.language,
            "tool": backend,
            "backend": backend,
            "mode": mode,
            "profile_id": profile.profile_id,
        }
        for key, value in expected.items():
            if key in result:
                supplied = (
                    canonical_language(result[key])
                    if key == "language"
                    else result[key]
                )
                if supplied != value:
                    raise ValueError(
                        "observation metadata conflicts with selected profile: " + key
                    )
        binding = {
            "profile": profile.as_dict(),
            "decision_policy_schema": profile.decision_policy_schema,
        }
        if profile.qualification != "LEGACY_POLICY_V1":
            return {
                **rejected,
                **binding,
                "status": "PROFILE_NOT_QUALIFIED",
                "verification": "PROFILE_NOT_QUALIFIED",
                "code": "PROFILE_NOT_QUALIFIED",
                "message": "Registered v2 profiles have no installed adapter or qualified claim authority.",
            }
        # Import only after a known language-specific v1 route has been resolved.
        from .verification_policy import decide_result

        decision = decide_result(
            result, tool=backend, mode=mode, workspace_root=workspace_root
        )
        if decision["claim"] not in ("NO_PROOF", profile.maximum_claim):
            raise ValueError("legacy result exceeds selected profile claim ceiling")
        return {
            **decision,
            "schema": rejected["schema"],
            **binding,
            "registry_sha256": rejected["registry_sha256"],
            "invocation_authorized": False,
            "profile_boundary_verified": False,
            "normalization_verified": False,
        }
    except (ValueError, TypeError, OverflowError) as exc:
        return {**rejected, "code": "PROFILE_REJECTED", "message": str(exc)}
