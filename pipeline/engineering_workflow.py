"""Connected candidate test plans and declared traceability from captured models."""

from dataclasses import asdict, dataclass
import html
from pipeline import db_model
from pipeline.bounded_inputs import CaptureBudget
from pipeline.generation_workflows import (
    MAX_INPUT,
    capture_source,
    check_path,
    effects,
    finish_generation,
    encoded,
    sha256,
)
from pipeline.requirements.models import parse
from pipeline.diagramming.views import extract
from pipeline.diagramming.plantuml import generate
from pipeline.rules.models import parse as parse_table
from pipeline.rules.workflow import bind
from pipeline.rules.analysis import analyse


@dataclass(frozen=True)
class EngineeringRequest:
    operation: str
    source: str
    rules: str | None = None
    database: str | None = None
    domain: str | None = None
    publish: bool = False
    consumer_evidence: str | None = None
    expected_consumer_evidence_sha256: str | None = None

    def __post_init__(self):
        if self.operation not in ("tests", "traceability", "report"):
            raise ValueError("unsupported engineering operation")
        check_path(self.source)
        for path in (self.rules, self.database, self.domain):
            if path is not None:
                check_path(path)
        if self.consumer_evidence is not None:
            import re

            check_path(self.consumer_evidence)
            if self.operation != "report" or self.rules is None:
                raise ValueError(
                    "consumer evidence requires report mode and explicit rules"
                )
            if not isinstance(
                self.expected_consumer_evidence_sha256, str
            ) or not re.fullmatch(
                r"[a-f0-9]{64}", self.expected_consumer_evidence_sha256
            ):
                raise ValueError("consumer evidence requires its exact manifest digest")
        elif self.expected_consumer_evidence_sha256 is not None:
            raise ValueError("expected consumer evidence digest requires a manifest")
        self.required_effects()

    def required_effects(self):
        return effects(self.source, self.publish)

    def as_dict(self):
        value = asdict(self)
        if self.consumer_evidence is None:
            value.pop("consumer_evidence")
            value.pop("expected_consumer_evidence_sha256")
        return value


def build(catalogue, documents, identities):
    nodes = []
    edges = []
    tests = []
    views = []
    unresolved = []
    node_keys = set()

    def node(identifier, kind, label, input_key, pointer):
        key = input_key + ":" + identifier
        if key not in node_keys:
            node_keys.add(key)
            nodes.append(
                {
                    "id": key,
                    "kind": kind,
                    "label": label,
                    "input_sha256": identities[input_key]["sha256"],
                    "pointer": pointer,
                }
            )
        return key

    def edge(source, target, basis="DECLARED"):
        edges.append({"source": source, "target": target, "basis": basis})

    req = {
        r.id: node(r.id, "requirement", r.text, "requirements", f"/requirements/{i}")
        for i, r in enumerate(catalogue.requirements)
    }
    for i, actor in enumerate(catalogue.actors):
        actor_key = node(actor.id, "actor", actor.name, "requirements", f"/actors/{i}")
        for r in actor.requirements:
            edge(req[r], actor_key)
    for i, uc in enumerate(catalogue.use_cases):
        key = node(uc.id, "usecase", uc.name, "requirements", f"/use_cases/{i}")
        for r in uc.requirements:
            edge(req[r], key)
        for j, step in enumerate(uc.main_flow):
            sk = node(
                step.id,
                "step",
                step.action,
                "requirements",
                f"/use_cases/{i}/main_flow/{j}",
            )
            edge(key, sk)
            for r in step.requirements:
                edge(req[r], sk)
        scenarios = [
            (
                uc.id + "-MAIN",
                list(uc.main_flow),
                list(uc.postconditions),
                uc.requirements,
                None,
            )
        ]
        for j, alt in enumerate(uc.alternatives):
            anchor = next(
                k for k, s in enumerate(uc.main_flow) if s.id == alt.after_step
            )
            scenarios.append(
                (
                    alt.id,
                    [*uc.main_flow[: anchor + 1], *alt.steps],
                    [alt.outcome, *("Preserve " + x for x in alt.preserves)],
                    uc.requirements,
                    alt.condition,
                )
            )
            for k, step in enumerate(alt.steps):
                sk = node(
                    step.id,
                    "step",
                    step.action,
                    "requirements",
                    f"/use_cases/{i}/alternatives/{j}/steps/{k}",
                )
                edge(key, sk)
                for r in step.requirements:
                    edge(req[r], sk)
        for scenario, steps, expected, requirements, condition in scenarios:
            test = {
                "id": "TEST-" + sha256(encoded(["usecase", scenario]))[:16],
                "scenario": scenario,
                "use_case": uc.id,
                "preconditions": list(uc.preconditions)
                + ([condition] if condition else []),
                "steps": [s.action for s in steps],
                "expected": expected,
                "oracle_status": "DECLARED",
                "requirements": list(requirements),
                "execution": "NOT_EXECUTED",
                "claim": "NO_PROOF",
            }
            tests.append(test)
            tk = node(test["id"], "test", scenario, "requirements", f"/use_cases/{i}")
            edge(key, tk, "DETERMINISTIC_DERIVATION")
            for r in requirements:
                edge(req[r], tk)
        for view in ("activity", "sequence"):
            graph, _ = extract(
                documents["requirements"],
                view,
                identities["requirements"]["sha256"],
                use_case=uc.id,
            )
            views.append(
                {
                    "name": uc.id + "-" + view,
                    "diagram": graph.model_dump(mode="json"),
                    "plantuml": generate(graph),
                }
            )
    if catalogue.use_cases:
        graph, _ = extract(
            documents["requirements"], "usecase", identities["requirements"]["sha256"]
        )
        views.insert(
            0,
            {
                "name": "usecases",
                "diagram": graph.model_dump(mode="json"),
                "plantuml": generate(graph),
            },
        )
    if "rules" in documents:
        table = parse_table(documents["rules"])
        bind(table, catalogue, identities["requirements"])
        analysis = analyse(table)
        tests.extend(analysis["tests"])
        for i, row in enumerate(table.rules):
            key = node(row.id, "rule", row.id, "rules", f"/rules/{i}")
            for r in row.requirements:
                edge(req[r], key)
        for test in analysis["tests"]:
            key = node(test["id"], "test", test["id"], "rules", "")
            for r in test["requirements"]:
                edge(req[r], key)
            for row in test["matched_rules"]:
                edge("rules:" + row, key, "DETERMINISTIC_DERIVATION")
    else:
        analysis = None
    targets = {}
    if "database" in documents:
        document = documents["database"]
        if not isinstance(document, dict):
            raise ValueError("database input must be a model object")
        model = db_model.review(document.get("model", document))
        prefix = "/model" if "model" in document else ""
        for i, table in enumerate(model["tables"]):
            for j, column in enumerate(table["columns"]):
                identifier = table["name"] + "." + column["name"]
                targets["database_column", identifier] = node(
                    identifier,
                    "database_column",
                    identifier,
                    "database",
                    f"{prefix}/tables/{i}/columns/{j}",
                )
        for view in ("class", "erd"):
            graph, _ = extract(document, view, identities["database"]["sha256"])
            views.append(
                {
                    "name": view,
                    "diagram": graph.model_dump(mode="json"),
                    "plantuml": generate(graph),
                }
            )
    if "domain" in documents:
        from pipeline.diagramming.views import domain_model

        domain = domain_model(documents["domain"])
        for kind, items, field in [
            ("v2_invariant", domain.tlc_invariants, "tlc_invariants"),
            ("v2_operation", domain.operations, "operations"),
        ]:
            for i, item in enumerate(items):
                identifier = item.id if kind == "v2_invariant" else item.name
                targets[kind, identifier] = node(
                    identifier, kind, identifier, "domain", f"/{field}/{i}"
                )
        graph, _ = extract(documents["domain"], "state", identities["domain"]["sha256"])
        views.append(
            {
                "name": "state",
                "diagram": graph.model_dump(mode="json"),
                "plantuml": generate(graph),
            }
        )
    for link in catalogue.model_links:
        target = targets.get((link.target_kind, link.target))
        if target:
            edge(req[link.requirement], target)
        else:
            unresolved.append(
                {
                    "requirement": link.requirement,
                    "target_kind": link.target_kind,
                    "target": link.target,
                    "reason": "TARGET_NOT_CAPTURED_OR_ABSENT",
                }
            )
    if len(nodes) > 2048 or len(edges) > 8192 or len(tests) > 1024:
        raise ValueError("engineering graph or test-plan size limit exceeded")
    linked = {edge["source"] for edge in edges}
    return {
        "catalogue_status": "CANDIDATE",
        "tests": tests,
        "rule_analysis": analysis,
        "traceability": {
            "nodes": nodes,
            "edges": edges,
            "unresolved_links": unresolved,
            "requirements_without_outgoing_links": [
                r for r in req if req[r] not in linked
            ],
        },
        "views": views,
        "verification_evidence": "NOT_SUPPLIED",
        "tests_executed": False,
        "review_authenticated": False,
        "claim": "NO_PROOF",
        "limitations": [
            "All requirement and cross-model associations are declarations, not semantic equivalence.",
            "Expected test outcomes are specifications; no test or verifier is executed.",
            "Diagrams do not establish implementation conformance, specification adequacy or authenticated review.",
        ],
    }


def markdown(payload):
    def text(value):
        return html.escape(str(value)).replace("|", "&#124;").replace("\n", " ")

    lines = [
        "# Candidate engineering report",
        "",
        "Claim: NO_PROOF. Tests: NOT_EXECUTED. Verification evidence: NOT_SUPPLIED.",
        "",
        "| Test | Scenario | Oracle |",
        "| --- | --- | --- |",
    ]
    lines.extend(
        "| "
        + text(t["id"])
        + " | "
        + text(t.get("scenario", t.get("matched_rules")))
        + " | "
        + text(t["oracle_status"])
        + " |"
        for t in payload["tests"]
    )
    lines += [
        "",
        "## Claim limits",
        "",
        *("- " + text(x) for x in payload["limitations"]),
    ]
    report = "\n".join(lines) + "\n"
    if payload.get("retained_consumer") is not None:
        from .engineering_report import markdown as retained_markdown

        report = report.replace(
            "Claim: NO_PROOF. Tests: NOT_EXECUTED. Verification evidence: NOT_SUPPLIED.",
            "Claim: NO_PROOF. Model test plans: NOT_EXECUTED by this report. Retained consumer evidence: included separately below.",
        )
        report += retained_markdown(payload["retained_consumer"])
    return report


def run(request, context):
    for effect in request.required_effects():
        context.require(effect)
    budget = CaptureBudget(
        min(MAX_INPUT, context.resource_budget.get("max_input_bytes", MAX_INPUT)), 4
    )
    documents = {}
    identities = {}
    artifacts = {}
    for key, path in [
        ("requirements", request.source),
        ("rules", request.rules),
        ("database", request.database),
        ("domain", request.domain),
    ]:
        if path:
            content, identities[key] = capture_source(path, context, budget)
            documents[key] = db_model.decode(content)
            artifacts["inputs/" + key + ".json"] = content
    catalogue = parse(documents["requirements"])
    payload = build(catalogue, documents, identities)
    # Pointer roots remain against original captured envelopes, not normalized copies.
    prefix = (
        "/result/catalogue"
        if documents["requirements"].get("schema")
        == "formalspecgen-generation-result-v1"
        else "/catalogue"
        if "catalogue" in documents["requirements"]
        else ""
    )
    for node in payload["traceability"]["nodes"]:
        if node["id"].startswith("requirements:"):
            node["pointer"] = prefix + node["pointer"]
    if "rules" in documents:
        value = documents["rules"]
        rule_prefix = (
            "/result/table"
            if value.get("schema") == "formalspecgen-generation-result-v1"
            else "/table"
            if "table" in value
            else ""
        )
        for node in payload["traceability"]["nodes"]:
            if node["id"].startswith("rules:"):
                node["pointer"] = rule_prefix + node["pointer"]
    if request.consumer_evidence is not None:
        from .engineering_evidence import capture_bundle
        from .engineering_report import attach

        summary, recorded, inventory, retained = capture_bundle(
            request, context, identities
        )
        identities["consumer_evidence"] = inventory["manifest.json"]
        identities["consumer_evidence_payload"] = inventory["generated.json"]
        identities["consumer_bundle"] = inventory
        artifacts.update(retained)
        attach(payload, summary, recorded, identities)
    report = markdown(payload)
    if request.operation == "tests":
        payload = {
            k: v for k, v in payload.items() if k not in ("views", "traceability")
        }
    elif request.operation == "traceability":
        payload = {k: v for k, v in payload.items() if k != "views"}
    else:
        payload["markdown"] = report
    if request.operation == "report":
        artifacts["engineering-report.md"] = report
        for view in payload["views"]:
            artifacts["views/" + view["name"] + ".puml"] = view["plantuml"]
    return finish_generation(
        payload,
        request=request,
        context=context,
        input_identity=identities,
        workflow="engineering",
        generated_artifacts=artifacts,
        status="ENGINEERING_EVIDENCE_REPORT"
        if request.consumer_evidence is not None
        else "CANDIDATE_ENGINEERING_PACKAGE",
        max_publication_bytes=24_000_000
        if request.consumer_evidence is not None
        else 5_000_000,
    )
