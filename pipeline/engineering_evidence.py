# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Bounded, non-executing replay of retained finite-consumer v1 evidence."""

from dataclasses import asdict, fields
from pathlib import Path
import re
from pipeline import db_model
from pipeline.bounded_inputs import CaptureBudget, input_path, input_directory, capture
from pipeline.evidence_applicability import evaluate_evidence_applicability
from pipeline.execution import ExecutionObservation
from pipeline.generation_workflows import encoded, sha256
from pipeline.lifecycle import RunLedger
from pipeline.pari_scope.action_model import Specification, Projection, ActionWorld
from pipeline.pari_scope.action_reference import check
from pipeline.pari_scope.action_workflow import counterexample, source_case
from pipeline.pari_scope.consumer_oracle import cases as oracle_cases, compare
from pipeline.pari_scope.consumer_execution import POLICY, COMMAND, NODE_SIZE
from pipeline.pari_scope.execution import NODE_SHA256
from pipeline.pari_scope.models import bounded_tree
from pipeline.pari_scope.rules_projection import enumerate_cases
from pipeline.pari_scope.workflow import ProjectionRequest
from pipeline.requirements.models import parse as parse_catalogue
from pipeline.rules.models import parse as parse_table
from pipeline.rules.workflow import bind

MAX_EVIDENCE_BYTES = 16_000_000
MAX_EVIDENCE_FILES = 16
DRIVER_SHA256 = "cc71e795db7644c73c7dbed2d5dabad525bd490e326e9f7cfe2b1cdf35181201"
DRIVER_SIZE = 530
BASE_FILES = (
    "run.json",
    "001-proof.json",
    "generated.json",
    "generation-receipt.json",
    "captured-input",
    "source-table.json",
    "source-catalogue.json",
    "action-projection.json",
    "action-audit.json",
    "oracle.json",
    "input-cases.json",
    "consumer.cjs",
)
STATUSES = {
    "CONSUMER_TESTED",
    "CONSUMER_MISMATCH",
    "CONSUMER_OUTPUT_INVALID",
    "NO_CASES",
    "PROJECTION_LOSS",
    "TOOL_UNAVAILABLE",
    "ASSET_INVALID",
    "ASSET_IDENTITY_MISMATCH",
    "RESOURCE_LIMIT",
    "EXECUTION_FAILED",
    "OBSERVATION_MISMATCH",
}


class EngineeringEvidenceError(ValueError):
    def __init__(self, message, code="EVIDENCE_REJECTED"):
        super().__init__(message)
        self.code = code


def need(value, message):
    if not value:
        raise EngineeringEvidenceError(message)


def same(left, right, message):
    need(
        encoded(sorted(left) if isinstance(left, set) else left)
        == encoded(sorted(right) if isinstance(right, set) else right),
        message,
    )


def decode(raw):
    value = db_model.decode(raw)
    bounded_tree(value)
    return value


def identity(value, raw):
    need(
        isinstance(value, dict) and set(value) == {"path", "sha256", "size"},
        "unsupported retained input identity",
    )
    path = value["path"]
    need(
        isinstance(path, str)
        and 0 < len(path) <= 4096
        and "\0" not in path
        and not Path(path).is_absolute()
        and ".." not in Path(path).parts,
        "invalid recorded source path",
    )
    same(
        {"sha256": value["sha256"], "size": value["size"]},
        {"sha256": sha256(raw), "size": len(raw)},
        "retained source bytes differ from identity",
    )


def capture_bundle(request, context, report_identities):
    try:
        return _capture_bundle(request, context, report_identities)
    except (KeyError, TypeError, IndexError, AttributeError) as exc:
        raise EngineeringEvidenceError(
            "malformed or unsupported retained consumer evidence"
        ) from exc
    except OSError as exc:
        raise EngineeringEvidenceError(
            "retained consumer artifact unavailable: " + str(exc)
        ) from exc


def _capture_bundle(request, context, report_identities):
    _, relative = input_path(request.consumer_evidence, context)
    need(
        relative.name == "manifest.json",
        "consumer evidence must name a retained manifest.json",
    )
    budget = CaptureBudget(
        min(
            MAX_EVIDENCE_BYTES,
            context.resource_budget.get("max_evidence_bytes", MAX_EVIDENCE_BYTES),
        ),
        min(
            MAX_EVIDENCE_FILES,
            context.resource_budget.get("max_evidence_files", MAX_EVIDENCE_FILES),
        ),
    )
    retained = {}
    with input_directory(relative, context) as directory:

        def read(name):
            if name not in retained:
                retained[name] = capture(name, directory, context, budget)
            return retained[name]

        raw = read("manifest.json")
        need(
            sha256(raw) == request.expected_consumer_evidence_sha256,
            "consumer manifest differs from accepted digest",
        )
        manifest = decode(raw)
        need(
            isinstance(manifest, dict)
            and set(manifest)
            == {
                "schema",
                "run_id",
                "artifacts",
                "terminal",
                "committed_at",
                "publication_guarantee",
            },
            "unsupported manifest fields",
        )
        need(
            manifest["publication_guarantee"] == "application-write-once",
            "unsupported publication guarantee",
        )
        need(
            isinstance(manifest["run_id"], str)
            and re.fullmatch(r"[a-f0-9]{32}", manifest["run_id"]),
            "invalid consumer run identity",
        )
        same(
            [a.get("path") for a in manifest["artifacts"]],
            ["run.json", "001-proof.json"],
            "unsupported consumer ledger inventory",
        )
        for name in BASE_FILES:
            read(name)
        checked = RunLedger.validate_captured(manifest, retained.__getitem__)
        need(
            checked["valid"],
            "consumer ledger integrity failed: " + checked.get("message", ""),
        )
        terminal = manifest["terminal"]
        need(
            terminal.get("workflow") == "finite-consumer"
            and terminal.get("final_status") in STATUSES,
            "unsupported retained workflow/status",
        )
        status = terminal["final_status"]
        if status in ("CONSUMER_TESTED", "CONSUMER_MISMATCH"):
            read("consumer-output.json")
        elif status == "CONSUMER_OUTPUT_INVALID":
            read("consumer-output.txt")
    summary, payload = replay(retained, report_identities)
    inventory = {
        name: {
            "path": str(relative.parent / name),
            "sha256": sha256(raw),
            "size": len(raw),
        }
        for name, raw in retained.items()
    }
    summary.update(
        manifest_sha256=sha256(retained["manifest.json"]),
        run_id=manifest["run_id"],
        captured_files=inventory,
    )
    return (
        summary,
        payload,
        inventory,
        {"retained-consumer/" + n: b for n, b in retained.items()},
    )


def replay(retained, report_identities):
    manifest = decode(retained["manifest.json"])
    same(
        [a.get("path") for a in manifest.get("artifacts", [])],
        ["run.json", "001-proof.json"],
        "unsupported replay ledger inventory",
    )
    checked = RunLedger.validate_captured(manifest, retained.__getitem__)
    need(checked["valid"], "consumer ledger integrity failed during replay")
    terminal = manifest["terminal"]
    proof = decode(retained["001-proof.json"])
    decode(retained["run.json"])
    payload = decode(retained["generated.json"])
    receipt = decode(retained["generation-receipt.json"])
    same(
        set(terminal),
        {
            "schema",
            "workflow",
            "final_status",
            "claim",
            "request_satisfied",
            "workflow_request",
            "mcp_admission",
            "inputs",
            "semantic_bindings",
            "claim_limits",
            "execution_stages",
        },
        "unsupported terminal fields",
    )
    status = terminal["final_status"]
    keys = {
        "profile",
        "claim",
        "invocation_authorized",
        "review_authenticated",
        "source_refinement_proved",
        "actual_effects_checked",
        "pari_executed",
        "tests_executed",
        "inputs",
        "binding",
        "table_status",
        "model",
        "enumeration",
        "case_bindings",
        "projection_preserving",
        "projection_counterexample",
        "oracle",
        "consumer_sha256",
        "execution",
        "comparison",
        "first_mismatch",
        "outputs_match",
        "scope",
        "limitations",
    }
    if status not in (
        "CONSUMER_TESTED",
        "CONSUMER_MISMATCH",
        "NO_CASES",
        "PROJECTION_LOSS",
    ):
        keys.add("error")
    same(set(payload), keys, "unsupported retained consumer payload fields")
    need(
        isinstance(payload, dict) and isinstance(receipt, dict),
        "retained result/receipt must be objects",
    )
    same(
        set(receipt),
        set(
            (
                "schema",
                "workflow",
                "input",
                "request_sha256",
                "output_sha256",
                "claim",
                "generator_files",
                "tests_executed",
                "review_authenticated",
            )
        ),
        "unsupported receipt fields",
    )
    need(
        receipt["schema"] == "formalspecgen-generation-receipt-v1"
        and receipt["workflow"] == "finite-consumer",
        "unsupported generation receipt",
    )
    need(
        receipt["claim"] == "NO_PROOF" and receipt["review_authenticated"] is False,
        "retained receipt upgrades authority/claim",
    )
    need(
        receipt["output_sha256"] == sha256(retained["generated.json"]),
        "consumer output receipt digest differs",
    )
    need(
        retained["generated.json"] == encoded(payload),
        "consumer payload must be canonical v1 JSON",
    )
    request = ProjectionRequest(**terminal["workflow_request"])
    need(
        request.operation == "test-consumer" and request.publish,
        "only published consumer test runs are supported",
    )
    same(
        terminal["workflow_request"],
        request.as_dict(),
        "consumer request is not normalized",
    )
    need(
        receipt["request_sha256"] == sha256(encoded(request.as_dict())),
        "consumer request digest differs",
    )
    same(
        terminal["inputs"],
        {"captured": receipt["input"]},
        "consumer ledger input identities differ",
    )
    same(terminal["semantic_bindings"], receipt, "consumer terminal receipt differs")
    sources = receipt["input"]
    same(
        set(sources),
        {"specification", "table", "catalogue", "consumer"},
        "reporting requires bound consumer catalogue and table",
    )
    for key, name in [
        ("specification", "captured-input"),
        ("table", "source-table.json"),
        ("catalogue", "source-catalogue.json"),
        ("consumer", "consumer.cjs"),
    ]:
        identity(sources[key], retained[name])
    need(
        request.expected_consumer_sha256 == sources["consumer"]["sha256"],
        "accepted consumer digest differs",
    )
    need(
        request.expected_input_sha256 in (None, sources["specification"]["sha256"]),
        "accepted consumer specification differs",
    )
    comparison = evaluate_evidence_applicability(
        {
            key: {k: sources[source][k] for k in ("sha256", "size")}
            for key, source in [("requirements", "catalogue"), ("rules", "table")]
        },
        {
            key: {k: report_identities[key][k] for k in ("sha256", "size")}
            for key in ("requirements", "rules")
        },
        evidence_sha256=sha256(retained["manifest.json"]),
    )
    if not comparison.applicable:
        raise EngineeringEvidenceError(
            "report input binding differs: " + ", ".join(comparison.reasons),
            "EVIDENCE_SOURCE_MISMATCH",
        )
    spec = Specification.model_validate(decode(retained["captured-input"]))
    need(
        spec.catalogue is not None
        and spec.table.sha256 == sources["table"]["sha256"]
        and spec.catalogue.sha256 == sources["catalogue"]["sha256"],
        "retained specification source digests differ",
    )
    table = parse_table(decode(retained["source-table.json"]))
    catalogue = parse_catalogue(decode(retained["source-catalogue.json"]))
    need(
        bind(table, catalogue, sources["catalogue"]) == "DIGEST_BOUND_DECLARATIONS",
        "consumer requirements are unbound",
    )
    triples, enumeration = enumerate_cases(table, spec)
    bindings = [b for _, _, b in triples]
    model = Projection(
        schema_version="formalspecgen-action-projection-input-v1",
        question=spec.question,
        operators=tuple(p.name for p in spec.predicates),
        allowed=spec.allowed,
        actions=table.actions,
        worlds=tuple(
            ActionWorld(id=n, bits=bits, outputs=b["declared_actions"])
            for n, bits, b in triples
        ),
    )
    expected = oracle_cases(table)
    same(
        expected,
        [
            {
                "id": b["world_id"],
                "inputs": b["inputs"],
                "rule": b["rule"],
                "outputs": sorted(b["declared_actions"]),
                "requirements": b["requirements"],
            }
            for b in bindings
        ],
        "source enumerators disagree",
    )
    need(
        retained["action-projection.json"] == encoded(model.model_dump(mode="json")),
        "retained projected model differs",
    )
    audit = check(decode(retained["action-audit.json"]), model)
    same(
        payload["model"],
        model.model_dump(mode="json"),
        "consumer model payload differs",
    )
    same(payload["case_bindings"], bindings, "consumer case bindings differ")
    same(payload["enumeration"], enumeration, "consumer enumeration differs")
    same(
        payload["projection_preserving"],
        audit["preserving"],
        "consumer preservation finding differs",
    )
    same(
        payload["projection_counterexample"],
        counterexample(audit["witness"], bindings, model, catalogue, sources),
        "consumer projection witness differs",
    )
    same(payload["inputs"], sources, "consumer payload input binding differs")
    need(
        payload["binding"] == "DIGEST_BOUND_DECLARATIONS"
        and payload["table_status"] == "CANDIDATE",
        "consumer binding/status differs",
    )
    need(
        payload["profile"] == "finite-consumer-node-v1"
        and payload["scope"]
        == "RETURNED_ACTION_IDENTIFIERS_ON_DECLARED_FINITE_INPUT_GRID",
        "unsupported consumer profile/scope",
    )
    need(
        payload["consumer_sha256"] == sha256(retained["consumer.cjs"])
        and len(retained["consumer.cjs"]) <= 128000,
        "consumer implementation identity/bound differs",
    )
    for key in (
        "claim",
        "invocation_authorized",
        "review_authenticated",
        "source_refinement_proved",
        "actual_effects_checked",
        "pari_executed",
    ):
        same(
            payload[key],
            "NO_PROOF" if key == "claim" else False,
            "consumer claim/authority differs: " + key,
        )
    generators = receipt["generator_files"]
    need(
        isinstance(generators, dict) and 0 < len(generators) <= 64,
        "invalid recorded implementation identities",
    )
    for name, digest in generators.items():
        need(
            isinstance(name, str)
            and 0 < len(name) <= 240
            and not Path(name).is_absolute()
            and ".." not in Path(name).parts
            and "\0" not in name
            and isinstance(digest, str)
            and re.fullmatch(r"[a-f0-9]{64}", digest),
            "invalid recorded generator identity",
        )
    need(
        generators.get("pari_scope/consumer_driver.cjs") == DRIVER_SHA256,
        "unsupported v1 consumer driver identity",
    )
    inputs = [{"id": c["id"], "inputs": c["inputs"]} for c in expected]
    need(
        retained["oracle.json"] == encoded(expected)
        and retained["input-cases.json"] == encoded(inputs),
        "retained oracle/input bytes differ",
    )
    same(
        payload["oracle"],
        {
            "method": "independent-source-table-enumeration",
            "case_count": len(expected),
            "sha256": sha256(encoded(expected)),
            "provided_to_consumer": False,
        },
        "retained oracle metadata differs",
    )
    observation = payload["execution"]
    stages = [] if observation is None else [observation]
    identity_matches = False
    if observation is not None:
        same(
            set(observation),
            {f.name for f in fields(ExecutionObservation)},
            "unsupported execution observation fields",
        )
        need(
            isinstance(observation["status"], str)
            and isinstance(observation["output"], str)
            and len(observation["output"].encode()) <= POLICY.max_output_bytes
            and type(observation["exit_code"]) is int
            and type(observation["timed_out"]) is bool
            and type(observation["output_truncated"]) is bool,
            "invalid execution observation types/bounds",
        )
        records = sorted(
            [
                {"path": name, "size": len(raw), "sha256": sha256(raw)}
                for name, raw in [
                    ("consumer.cjs", retained["consumer.cjs"]),
                    ("cases.json", encoded(inputs)),
                ]
            ]
            + [
                {"path": "node", "size": NODE_SIZE, "sha256": NODE_SHA256},
                {
                    "path": "consumer_driver.cjs",
                    "size": DRIVER_SIZE,
                    "sha256": DRIVER_SHA256,
                },
            ],
            key=lambda r: r["path"],
        )
        # The driver size is an immutable part of the supported v1 snapshot.
        identity_matches = (
            encoded(observation["snapshot_files"]) == encoded(records)
            and observation["snapshot_manifest_sha256"] == sha256(encoded(records))
            and encoded(observation["command"]) == encoded(COMMAND)
            and observation["tool"] == "finite-consumer-node"
            and observation["readonly_paths"] == []
            and encoded(observation["requested_policy"]) == encoded(asdict(POLICY))
            and encoded(observation["enforced_policy"]) == encoded(asdict(POLICY))
            and observation["policy_compliance"] == "ENFORCED"
        )
    status = terminal["final_status"]
    tests = status in ("CONSUMER_TESTED", "CONSUMER_MISMATCH")
    if tests or status == "CONSUMER_OUTPUT_INVALID":
        need(
            bool(expected) and audit["preserving"] is True and observation is not None,
            "comparison lacks a nonempty preserved model and execution",
        )
        need(
            identity_matches
            and observation["status"] == "COMPLETED"
            and observation["exit_code"] == 0
            and observation["timed_out"] is False
            and observation["output_truncated"] is False,
            "complete consumer observation identity/policy differs",
        )
        raw = retained["consumer-output.json" if tests else "consumer-output.txt"]
        need(
            raw == observation["output"].encode(),
            "consumer stdout differs from observation",
        )
        try:
            rows = compare(decode(raw), expected)
        except ValueError:
            need(not tests, "completed consumer output failed independent replay")
            rows = None
        else:
            need(tests, "invalid-output status contradicts complete output")
    else:
        rows = None
    if tests:
        same(payload["comparison"], rows, "retained comparisons disagree with oracle")
        matched = all(row["matches"] for row in rows)
        same(payload["outputs_match"], matched, "retained all-case decision differs")
        need(
            status == ("CONSUMER_TESTED" if matched else "CONSUMER_MISMATCH"),
            "retained verdict contradicts observed outputs",
        )
        first = next((i for i, row in enumerate(rows) if not row["matches"]), None)
        witness = (
            None
            if first is None
            else {
                **rows[first],
                "source": source_case(
                    bindings[first],
                    model.worlds[first].bits,
                    {a.id: a for a in table.actions},
                    catalogue,
                ),
                "captured_sources": sources,
                "requirement_link_policy": "DECLARED_DIGEST_BOUND_REFERENCES_ONLY",
            }
        )
        same(
            payload["first_mismatch"],
            witness,
            "consumer source-linked mismatch differs",
        )
    else:
        need(
            payload["comparison"] is None
            and payload["outputs_match"] is None
            and payload["first_mismatch"] is None,
            "incomplete consumer claimed comparison results",
        )
        if status == "NO_CASES":
            need(
                not expected and observation is None,
                "no-cases state contradicts model/execution",
            )
        elif status == "PROJECTION_LOSS":
            need(
                bool(expected) and audit["preserving"] is False and observation is None,
                "projection-loss state contradicts model/execution",
            )
        else:
            need(
                bool(expected)
                and audit["preserving"] is True
                and payload["error"]["code"] == status,
                "failure status contradicts model/error",
            )
            if status in (
                "TOOL_UNAVAILABLE",
                "ASSET_INVALID",
                "ASSET_IDENTITY_MISMATCH",
            ):
                need(observation is None, "unavailable asset unexpectedly executed")
            else:
                need(
                    observation is not None,
                    "execution failure lacks retained observation",
                )
                resource = (
                    observation["timed_out"]
                    or observation["output_truncated"]
                    or observation["status"].endswith("_LIMIT_EXCEEDED")
                    or observation["status"]
                    in ("MEMORY_LIMIT", "PROCESS_LIMIT", "OUTPUT_LIMIT", "TIMEOUT")
                )
                incomplete = (
                    observation["status"] != "COMPLETED"
                    or observation["exit_code"] != 0
                    or observation["policy_compliance"] != "ENFORCED"
                )
                if status == "RESOURCE_LIMIT":
                    need(resource, "resource-limit verdict lacks an observed limit")
                elif status == "EXECUTION_FAILED":
                    need(
                        incomplete and not resource,
                        "execution-failure verdict contradicts observation",
                    )
                elif status == "OBSERVATION_MISMATCH":
                    need(
                        not incomplete and not resource and not identity_matches,
                        "observation-mismatch verdict lacks mismatched identity",
                    )
    same(payload["tests_executed"], tests, "consumer test-execution flag differs")
    same(
        receipt["tests_executed"], tests, "consumer receipt test-execution flag differs"
    )
    same(
        terminal["request_satisfied"],
        status == "CONSUMER_TESTED",
        "consumer terminal satisfaction differs",
    )
    same(
        terminal["claim_limits"],
        {"proof": False, "tests_executed": tests},
        "consumer ledger claim limits differ",
    )
    same(terminal["claim"], "NO_PROOF", "consumer ledger claim differs")
    same(
        terminal["schema"],
        "formalspecgen-multistage-evidence-v1",
        "unsupported terminal schema",
    )
    same(terminal["execution_stages"], stages, "consumer terminal observations differ")
    same(
        proof["evidence"],
        {
            "inputs": terminal["inputs"],
            "stages": stages,
            "semantic_bindings": receipt,
            "claim_limits": terminal["claim_limits"],
            "stage_output_sha256": [sha256(s["output"].encode()) for s in stages],
        },
        "consumer proof semantic bindings differ",
    )
    for key, value in {
        "workflow": "finite-consumer",
        "workflow_request": request.as_dict(),
        "mcp_admission": terminal["mcp_admission"],
        "stage_count": len(stages),
        "schema": "formalspecgen-multistage-evidence-v1",
    }.items():
        same(proof["details"][key], value, "consumer proof details differ")
    for key, value in {
        "status": status,
        "claim": "NO_PROOF",
        "state": "PROOF",
        "sequence": 1,
    }.items():
        same(proof[key], value, "consumer ledger state differs")
    summary = {
        "schema": "formalspecgen-retained-consumer-summary-v1",
        "recorded_status": status,
        "scope": payload["scope"],
        "integrity": {"status": "REPLAY_MATCHED", "valid": True},
        "authenticity": {"status": "NOT_ASSESSED"},
        "input_binding": {
            "status": "MATCH",
            "scope": "CAPTURED_REPORT_REQUIREMENTS_AND_RULES_ONLY",
            "expected_context_sha256": comparison.expected_context_sha256,
            "recorded_context_sha256": comparison.recorded_context_sha256,
            "full_applicability_established": False,
            "evidence_reuse_authorized": False,
        },
        "producer": {
            "generator_files": generators,
            "identity_status": "RECORDED_NOT_AUTHENTICATED",
            "request": request.as_dict(),
            "recorded_admission": terminal["mcp_admission"],
        },
        "model_analysis": {
            "projection_preserving": audit["preserving"],
            "declared_case_count": len(expected),
            "counterexample": payload["projection_counterexample"],
        },
        "execution": {
            "status": "NOT_EXECUTED" if observation is None else observation["status"],
            "exit_code": None if observation is None else observation["exit_code"],
            "timed_out": None if observation is None else observation["timed_out"],
            "output_truncated": None
            if observation is None
            else observation["output_truncated"],
            "identity_status": "NOT_OBSERVED"
            if observation is None
            else "MATCH"
            if identity_matches
            else "MISMATCH_RECORDED",
            "recorded_policy_compliance": None
            if observation is None
            else observation["policy_compliance"],
            "source_claim_authenticated": False,
        },
        "retained_tests_executed": tests,
        "outputs_match": payload["outputs_match"],
        "comparisons": rows,
        "first_mismatch": payload["first_mismatch"],
        "catalogue_assumptions": list(catalogue.assumptions),
        "unresolved_assumptions": [
            "Declared bounds and rule-to-requirement mappings require human review.",
            "Only the declared grid in one process order was tested; other inputs and histories remain untested.",
            "Returned identifiers do not establish external business effects.",
            "Producer authenticity, current implementation/dependency/toolchain/policy applicability and evidence sufficiency are not established.",
        ],
        "report_executed_tests": False,
        "review_authenticated": False,
        "claim": "NO_PROOF",
    }
    return summary, payload
