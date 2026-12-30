# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Optional installed native core; this adapter and input normalization are not proved."""
import importlib
import importlib.util
import os
from pathlib import Path
import sys

from .claim_core_qualification import verify_installed

_TOOLS = ("openjml", "frama-c", "prusti", "kani", "esbmc")
_MODES = ("esc", "parse", "check", "compile")
_STATUSES = ("VERIFIED", "PARSED", "STATIC_CHECKED", "RUST_CHECKED", "C_CHECKED", "COMPILED")
_CLAIMS = ("NO_PROOF", "STATIC_CHECK", "BOUNDED_EVIDENCE", "BOUNDED_CPP_PROOF", "DEDUCTIVE_PROOF")


def native_decision(*, tool, mode, status, completeness, completed, dropped,
                    consistent, prior_allows, backend_no_proof, provenance=None, workspace_root=None):
    """Return a checked native decision, or None for a Python-only installation.

    A present-but-broken core is never treated as absent. Required-native
    deployments also fail closed when the optional extension is missing.
    """
    workspace = Path(workspace_root).resolve() if workspace_root is not None else Path.cwd().resolve()
    state = provenance if provenance is not None else {}
    receipt = os.environ.get("FORMALSPECGEN_CLAIM_CORE_QUALIFICATION")
    qualified_required = bool(receipt) or os.environ.get("FORMALSPECGEN_REQUIRE_QUALIFIED_CLAIM_CORE") == "1"
    required = qualified_required or os.environ.get("FORMALSPECGEN_REQUIRE_VERIFIED_CLAIM_CORE") == "1"
    state.update({"schema": "formalspecgen-claim-core-provenance-v1",
                  "execution_mode": "NOT_RUN", "required_native": required,
                  "required_qualification": qualified_required, "policy_schema": 1,
                  "workspace_root": str(workspace),
                  "core_revision": None, "wheel_sha256": None,
                  "qualification": "NOT_CONFIGURED", "normalization_verified": False})
    try:
        checked = None
        if qualified_required:
            if not receipt:
                raise ValueError("qualified-native mode requires an operator deployment receipt")
            identity, checked = verify_installed(Path(receipt), workspace)
            state.update(identity)
        if checked is not None:
            spec = importlib.util.find_spec("fsg_verified_claims")
            if spec is None or not spec.origin or Path(spec.origin).absolute() not in checked:
                raise ValueError("native module import would load an unqualified wrapper")
        try:
            core = importlib.import_module("fsg_verified_claims")
        except ModuleNotFoundError as exc:
            if exc.name != "fsg_verified_claims" or required:
                raise
            state["execution_mode"] = "PYTHON_REFERENCE"
            return None
        if checked is not None:
            wrapper = Path(core.__file__).absolute()
            native_module = sys.modules.get(core.decide_v1.__module__)
            binary = Path(getattr(native_module, "__file__", "")).absolute()
            if wrapper not in checked or binary not in checked:
                raise ValueError("loaded native module is not the qualified installed payload")
        decision = _invoke(core, tool, mode, status, completeness, completed,
                           dropped, consistent, prior_allows, backend_no_proof)
        state["execution_mode"] = "QUALIFIED_NATIVE_CROSSCHECKED" if checked is not None else "NATIVE_CROSSCHECKED"
        return decision
    except Exception:
        state["execution_mode"] = "REJECTED"
        raise


def _invoke(core, tool, mode, status, completeness, completed, dropped,
            consistent, prior_allows, backend_no_proof):
    if type(core.POLICY_SCHEMA) is not int or core.POLICY_SCHEMA != 1:
        raise ValueError("unsupported native claim policy schema")
    values = (tool, mode, status)
    discriminators = tuple(items.index(value) if value in items else len(items)
                           for items, value in zip((_TOOLS, _MODES, _STATUSES), values))
    complete = 0 if completeness is None else 1 if completeness is True else 2
    result = core.decide_v1(*discriminators, complete, completed, dropped,
                            consistent, prior_allows, backend_no_proof)
    if (type(result) is not tuple or len(result) != 2 or type(result[0]) is not int
            or not 0 <= result[0] < len(_CLAIMS) or type(result[1]) is not bool):
        raise ValueError("invalid native claim policy result")
    return _CLAIMS[result[0]], result[1]
