"""Offline semantic replay rejects tampering even when outer digests are updated."""

import copy
import json
from pathlib import Path
import shutil

import pytest

from pipeline.generation_workflows import encoded, sha256
from scripts import qualify_pari_scope as replay
from scripts.qualify_pari_scope import Bundle, CASES, check_case, evaluate

FIXTURE = Path(__file__).parent / "fixtures" / "pari_scope_replay"


@pytest.fixture
def evidence(tmp_path, monkeypatch):
    # This regression artifact intentionally represents an older pinned context.
    # Production replay always derives expectations from the actual checked-out source.
    expected = json.loads((FIXTURE / "case.json").read_bytes())["result"]["receipt"][
        "generator_files"
    ]
    monkeypatch.setattr(replay, "generator_files", lambda: expected)
    root = tmp_path / "evidence"
    shutil.copytree(FIXTURE, root)
    return root, json.loads((root / "case.json").read_bytes())


def rewrite(root, case, leaf, mutate):
    """Update the public artifact binding as an adversarial bundle author can."""
    key = next(
        k for k in case["result"]["publication"]["artifacts"] if k.endswith("/" + leaf)
    )
    name = "mcp-hidden/" + key
    path = root / name
    obj = json.loads(path.read_bytes())
    mutate(obj)
    raw = encoded(obj)
    path.write_bytes(raw)
    case["artifacts"][name] = sha256(raw)
    case["result"]["publication"]["artifacts"][key].update(
        sha256=sha256(raw), size=len(raw)
    )
    return obj


def test_replay_valid_local_fixture(evidence):
    root, case = evidence
    files = check_case(case, Bundle(root))
    assert files["pari-audit.json"]
    assert len(CASES) == 18


@pytest.mark.parametrize(
    "field,value",
    [
        ("claim", "DEDUCTIVE_PROOF"),
        ("request_satisfied", False),
        ("status", "VERIFIED"),
    ],
)
def test_result_claim_and_outcome_tampering(evidence, field, value):
    root, case = evidence
    case["result"][field] = value
    with pytest.raises(ValueError):
        check_case(case, Bundle(root))


@pytest.mark.parametrize(
    "field",
    [
        "invocation_authorized",
        "review_authenticated",
        "source_refinement_proved",
        "tests_executed",
    ],
)
def test_authority_tampering(evidence, field):
    root, case = evidence
    case["result"]["result"][field] = True
    with pytest.raises(ValueError):
        check_case(case, Bundle(root))


@pytest.mark.parametrize(
    "leaf,field,value,message",
    [
        ("manifest.json", "claim", "DEDUCTIVE_PROOF", "terminal outcome"),
        ("manifest.json", "request_satisfied", False, "terminal outcome"),
        ("manifest.json", "execution_stages", [], "terminal observation"),
        ("manifest.json", "semantic_bindings", {}, "terminal receipt"),
        ("manifest.json", "workflow_request", {}, "terminal request"),
        ("manifest.json", "inputs", {}, "terminal input"),
        ("manifest.json", "claim_limits", {"proof": True}, "claim limits"),
    ],
)
def test_rehashed_manifest_semantic_contradiction(
    evidence, leaf, field, value, message
):
    root, case = evidence
    rewrite(root, case, leaf, lambda o: o["terminal"].__setitem__(field, value))
    with pytest.raises(ValueError, match=message):
        check_case(case, Bundle(root))


@pytest.mark.parametrize(
    "field,value",
    [
        ("claim", "DEDUCTIVE_PROOF"),
        ("status", "VERIFIED"),
        ("previous_artifact_sha256", "0" * 64),
    ],
)
def test_rehashed_proof_contradiction(evidence, field, value):
    root, case = evidence
    rewrite(root, case, "001-proof.json", lambda o: o.__setitem__(field, value))
    with pytest.raises(ValueError):
        check_case(case, Bundle(root))


def test_rehashed_reference_mismatch(evidence):
    root, case = evidence
    rewrite(root, case, "pari-audit.json", lambda o: o.__setitem__("expressible", True))
    with pytest.raises(ValueError, match="stdout/audit"):
        check_case(case, Bundle(root))


def test_digest_does_not_authenticate_runner_paths(evidence):
    root, case = evidence
    for record in case["result"]["publication"]["artifacts"].values():
        record["path"] = "/path/that/must/not/be/opened"
    assert check_case(case, Bundle(root))


@pytest.mark.parametrize("name", ["/etc/passwd", "../case.json", "a/../../case.json"])
def test_bundle_path_escape(evidence, name):
    root, _ = evidence
    with pytest.raises(ValueError):
        Bundle(root).read(name)


def test_bundle_rejects_symlink(evidence):
    root, _ = evidence
    (root / "link").symlink_to(root / "case.json")
    with pytest.raises(OSError):
        Bundle(root).read("link")


def test_bundle_rejects_parent_symlink(evidence):
    root, _ = evidence
    (root / "link").symlink_to(root, target_is_directory=True)
    with pytest.raises(OSError):
        Bundle(root).read("link/case.json")


def test_bundle_aggregate_limit(evidence):
    root, _ = evidence
    bundle = Bundle(root)
    bundle.budget.remaining_bytes = 1
    with pytest.raises(ValueError):
        bundle.read("case.json")


@pytest.mark.parametrize(
    "change", ["revision", "tree", "dirty", "missing", "duplicate"]
)
def test_report_identity_and_case_inventory(evidence, change):
    root, case = evidence
    record = {
        "schema": "formalspecgen-pari-scope19-acceptance-v2",
        "revision": "r",
        "tree": "t",
        "working_tree_clean": True,
        "claim": "NO_PROOF",
        "cases": [],
    }
    if change in {"revision", "tree"}:
        record[change] = "different"
    elif change == "dirty":
        record["working_tree_clean"] = False
    elif change == "duplicate":
        record["cases"] = [copy.deepcopy(case) for _ in CASES]
    (root / "acceptance.json").write_bytes(encoded(record))
    with pytest.raises(ValueError):
        evaluate(root, revision="r", tree="t")


def test_rehashed_generator_identity_mismatch(evidence):
    root, case = evidence
    case["result"]["receipt"]["generator_files"]["pari_scope/models.py"] = "0" * 64
    rewrite(
        root,
        case,
        "generation-receipt.json",
        lambda o: o["generator_files"].__setitem__("pari_scope/models.py", "0" * 64),
    )
    with pytest.raises(ValueError, match="implementation identity"):
        check_case(case, Bundle(root))
