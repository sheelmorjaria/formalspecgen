"""Generation is distinct from approval, SQL execution and native test evidence."""
import hashlib
import json
from pathlib import Path

import pytest

import mcp_server
from pipeline import cli, config, db_model, llm
from pipeline.database_workflow import DatabaseRequest, database_workflow
from pipeline.generation_workflows import encoded
from pipeline.mcp_policy import MCPPolicyViolation, authorize_mcp_invocation
from pipeline.test_generation_workflow import TestGenerationRequest as GenerationRequest
from pipeline.workflow_contracts import FixedEffectAuthority, WorkflowContext, WorkflowInterface


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    model = db_model.example()
    document = {"model": model, "requirement_bindings": [
        {"requirement_id": "REQ-001", "table": "order_line", "columns": ["order_id"]}]}
    (tmp_path / "model.json").write_text(json.dumps(document))
    return tmp_path, document


@pytest.mark.parametrize("operation", ["example", "design", "validate", "normalize", "generate-schema", "generate-tests", "build"])
def test_database_cli_mcp_equivalence_and_digest_binding(project, capsys, operation):
    root, document = project
    source = None if operation == "example" else "model.json"
    mcp = mcp_server.database_workflow(operation, source)
    assert mcp["request_satisfied"] and mcp["claim"] == "NO_PROOF"
    assert "provider_access" not in mcp["mcp_admission"]["granted_effects"]
    assert "external_execution" not in mcp["mcp_admission"]["granted_effects"]
    args = ["db", operation, *([source] if source else []), "--json", "-"]
    assert cli.main(args) == 0
    local = json.loads(capsys.readouterr().out)["result"]
    assert local == {k: v for k, v in mcp.items() if k != "mcp_admission"}
    assert local["receipt"]["output_sha256"] == hashlib.sha256(encoded(local["result"])).hexdigest()
    if source:
        assert local["receipt"]["input"]["sha256"] == hashlib.sha256((root / source).read_bytes()).hexdigest()
    assert local["publication"] is None and not (root / ".formalspecgen").exists()


def test_constraint_expectations_and_requirement_links_are_not_observations(project):
    result = mcp_server.database_workflow("generate-tests", "model.json")["result"]
    assert result["schema_stage"] == "initial" and not result["tests_executed"]
    assert result["transaction_policy"] == "fresh-setup-per-case-and-rollback"
    assert {c["expected_sqlstate"] for c in result["cases"]} == {"00000", "23502", "23503", "23505"}
    assert all(not c["executed"] for c in result["cases"])
    assert any("REQ-001" in c["requirement_ids"] for c in result["cases"])
    assert len({c["id"] for c in result["cases"]}) == len(result["cases"])


def test_database_cannot_call_provider_process_or_database(project, monkeypatch):
    import subprocess
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("process started"))
    monkeypatch.setattr(llm, "_chat_fn", lambda *a: pytest.fail("provider selected"))
    assert mcp_server.database_workflow("generate-tests", "model.json")["request_satisfied"]
    denied = authorize_mcp_invocation("database_workflow", mode="design", language="sql",
        backend="builtin-relational", effects=("provider_access",), provider="ollama")
    assert not denied.admitted


@pytest.mark.parametrize("content", [b"{}", b"[]", b'{"model":1,"model":2}', b"\xff", b"x" * 2_000_001])
def test_database_bad_captured_inputs_fail_closed(project, content):
    root, _ = project
    (root / "model.json").write_bytes(content)
    result = mcp_server.database_workflow("build", "model.json")
    assert not result["request_satisfied"] and result["claim"] == "NO_PROOF"


@pytest.mark.parametrize("source", ["missing.json", "../outside.json", "/etc/passwd", "linked.json"])
def test_database_paths_do_not_escape_capture(project, source):
    root, _ = project
    (root / "linked.json").symlink_to(root / "model.json")
    assert not mcp_server.database_workflow("design", source)["request_satisfied"]


@pytest.mark.parametrize("binding", [None, [{}], [{"requirement_id": "arbitrary", "table": "order_line", "columns": ["order_id"]}],
    [{"requirement_id": "REQ-1", "table": "absent", "columns": ["order_id"]}],
    [{"requirement_id": "REQ-1", "table": "order_line", "columns": ["missing"]}],
    [{"requirement_id": "REQ-1", "table": "order_line", "columns": ["order_id", "order_id"]}]])
def test_invalid_requirement_associations_are_rejected(project, binding):
    root, document = project
    document["requirement_bindings"] = binding
    (root / "model.json").write_text(json.dumps(document))
    assert not mcp_server.database_workflow("design", "model.json")["request_satisfied"]


def test_imported_report_cannot_inject_sql_or_upgrade_claim(project):
    root, document = project
    report = db_model.build(document["model"])
    report["initial"]["ddl"] = "DROP DATABASE production;"
    report["claim"] = "DEDUCTIVE_PROOF"
    (root / "saved.json").write_text(json.dumps(report))
    result = mcp_server.database_workflow("build", "saved.json")
    assert result["request_satisfied"] and result["result"]["claim"] == "NO_PROOF"
    assert "DROP DATABASE" not in json.dumps(result)


def test_publication_binds_exact_input_output_and_never_replaces(project):
    root, _ = project
    first = mcp_server.database_workflow("build", "model.json", True)
    assert first["request_satisfied"]
    publication = first["publication"]
    manifest = Path(publication["receipt"]["manifest_path"])
    assert hashlib.sha256(manifest.read_bytes()).hexdigest() == publication["receipt"]["manifest_sha256"]
    generated = next(Path(a["path"]) for key, a in publication["artifacts"].items() if key.endswith("/generated.json"))
    assert hashlib.sha256(generated.read_bytes()).hexdigest() == first["receipt"]["output_sha256"]
    captured = next(Path(a["path"]) for key, a in publication["artifacts"].items() if key.endswith("/captured-input"))
    assert captured.read_bytes() == (root / "model.json").read_bytes()
    original = manifest.read_bytes()
    second = mcp_server.database_workflow("build", "model.json", True)
    assert second["publication"]["receipt"]["manifest_path"] != str(manifest)
    assert manifest.read_bytes() == original


def test_published_example_feeds_design_without_manual_file_reconstruction(project):
    starter = mcp_server.database_workflow("example", publish=True)
    assert starter["request_satisfied"]
    artifact = next(a["path"] for key, a in starter["publication"]["artifacts"].items()
                    if key.endswith("/generated.json"))
    built = mcp_server.database_workflow("build", artifact)
    assert built["request_satisfied"]
    assert built["result"]["model"] == starter["result"]["model"]


def test_publication_failure_is_not_success_and_authority_cannot_widen(project, monkeypatch):
    import pipeline.generation_workflows as shared
    monkeypatch.setattr(shared, "publish_controlled_multistage_evidence", lambda *a, **kw: (_ for _ in ()).throw(OSError("storage unavailable")))
    result = mcp_server.database_workflow("build", "model.json", True)
    assert result["status"] == "PUBLICATION_FAILED" and not result["request_satisfied"]
    request = DatabaseRequest("design", "model.json", True)
    context = WorkflowContext(WorkflowInterface.CLI, FixedEffectAuthority(("workspace_read",)), Path.cwd(), ("workspace_read",))
    with pytest.raises(MCPPolicyViolation):
        database_workflow(request, context)


@pytest.mark.parametrize("language,source,reply", [
    ("java", "public class Sample {}", "```java\npublic class SampleTest {}\n```"),
    ("rust", "pub fn value() {}", "```rust\n#[test] fn test_value() {}\n```"),
    ("c", "void value(void) {}", "```c\nint main(void) { return 0; }\n```"),
    ("cpp", "void value() {}", "```cpp\nint main() { return 0; }\n```")])
def test_generation_shared_across_interfaces_without_execution(project, monkeypatch, capsys, language, source, reply):
    root, _ = project
    (root / "source").write_text(source)
    calls = []
    def chat(messages, model, temperature):
        calls.append((messages, model, temperature))
        return reply, "fixture", {}
    monkeypatch.setattr(llm, "_chat_fn", lambda provider: chat)
    monkeypatch.setattr(config, "OLLAMA_MODEL", "fixture")
    result = mcp_server.generate_tests("source", language, "ollama", "fixture")
    assert result["request_satisfied"] and result["claim"] == "NO_PROOF"
    assert not result["result"]["tests_executed"]
    assert "external_execution" not in result["mcp_admission"]["granted_effects"]
    assert cli.main(["test", "generate", "source", "--language", language, "--provider", "ollama", "--model", "fixture", "--json", "-"]) == 0
    local = json.loads(capsys.readouterr().out)["result"]
    assert local == {k: v for k, v in result.items() if k != "mcp_admission"}
    assert len(calls) == 2 and all(c[1] == "fixture" for c in calls)


@pytest.mark.parametrize("change", [{"language": "python"}, {"language": []}, {"provider": "unapproved"},
    {"model": "unapproved"}, {"publish": "true"}, {"source": "../source"}, {"diagnostics": "x" * 8001}])
def test_bad_test_requests_stop_before_provider(project, monkeypatch, change):
    monkeypatch.setattr(llm, "_chat_fn", lambda *a: pytest.fail("provider selected"))
    args = {"source": "source", "language": "rust", "provider": "ollama", **change}
    assert not mcp_server.generate_tests(**args)["request_satisfied"]


@pytest.mark.parametrize("response", [(None, "fixture", {}), ("x" * 512001, "fixture", {}),
    ("no fence", "fixture", {}), ("```rust\n\n```", "fixture", {}), None])
def test_bad_generated_tests_fail_without_execution(project, monkeypatch, response):
    root, _ = project
    (root / "source").write_text("pub fn value() {}")
    monkeypatch.setattr(llm, "_chat_fn", lambda *a: lambda *args: response)
    assert not mcp_server.generate_tests("source", "rust", "ollama")["request_satisfied"]


def test_java_target_and_provider_errors_fail_closed(project, monkeypatch):
    root, _ = project
    (root / "source").write_text("class NonPublic {}")
    monkeypatch.setattr(llm, "_chat_fn", lambda *a: pytest.fail("provider selected"))
    assert not mcp_server.generate_tests("source", "java", "ollama")["request_satisfied"]
    (root / "source").write_text("public class Sample {}")
    def fail(*args):
        raise llm.LLMError("UNAVAILABLE", "private endpoint data")
    monkeypatch.setattr(llm, "_chat_fn", lambda *a: fail)
    result = mcp_server.generate_tests("source", "java", "ollama")
    assert not result["request_satisfied"] and "private endpoint data" not in json.dumps(result)


def test_request_validation_and_result_budget(project):
    with pytest.raises(ValueError):
        DatabaseRequest("example", "model.json")
    with pytest.raises(ValueError):
        DatabaseRequest("run-sql", "model.json")
    with pytest.raises(ValueError):
        GenerationRequest("source", "rust", "ollama", diagnostics="unsupported")
    request = DatabaseRequest("build", "model.json")
    context = WorkflowContext.for_cli(request.required_effects(), resource_budget={"max_result_bytes": 1})
    with pytest.raises(ValueError, match="byte limit"):
        database_workflow(request, context)


def test_generation_publication_root_cannot_escape_or_follow_links(project):
    root, _ = project
    request = DatabaseRequest("design", "model.json", True)
    outside = root.parent / "unapproved-root"
    outside.mkdir()
    linked = root / "linked-output"
    linked.symlink_to(outside, target_is_directory=True)
    for output in (outside, linked / "nested", None):
        context = WorkflowContext.for_cli(request.required_effects(), output_root=output)
        result = database_workflow(request, context)
        assert result["status"] == "PUBLICATION_FAILED" and not result["request_satisfied"]
    assert not list(outside.iterdir())


def test_test_generation_defaults_match_and_java_diagnostics_are_delivered(project, monkeypatch, capsys):
    root, _ = project
    (root / "source").write_text("public class Sample {}")
    monkeypatch.setattr(config, "OLLAMA_MODEL", "fixture")
    captured = []
    def chat(messages, model, temperature):
        captured.append((messages, model))
        return "```java\npublic class SampleTest {}\n```", "fixture", {}
    monkeypatch.setattr(llm, "_chat_fn", lambda _: chat)
    remote = mcp_server.generate_tests("source", "java", "ollama", diagnostics="postcondition fails")
    assert remote["request_satisfied"]
    assert cli.main(["test", "generate", "source", "--language", "java", "--provider", "ollama",
                     "--diagnostics", "postcondition fails", "--json", "-"]) == 0
    local = json.loads(capsys.readouterr().out)["result"]
    assert local == {k: v for k, v in remote.items() if k != "mcp_admission"}
    assert all(model == "fixture" and "postcondition fails" in messages[1]["content"]
               for messages, model in captured)


@pytest.mark.parametrize("kind", ["boolean", "integer", "text", "date", "timestamptz"])
def test_constraint_tests_cover_typed_foreign_keys_and_record_exhausted_domain(project, kind):
    root, _ = project
    column = lambda name, type_: {"name": name, "type": type_, "nullable": False}
    tables = [
        {"name": "parent", "columns": [column("id", kind)], "pk": ["id"], "fks": [], "fds": []},
        {"name": "child", "columns": [column("id", "integer"), column("parent_id", kind)],
         "pk": ["id"], "fks": [{"columns": ["parent_id"], "table": "parent", "references": ["id"]}], "fds": []}]
    model = {"title": "Typed keys", "problem": "A linked child", "requirements": ["Parent exists"],
             "assumptions": [], "tables": tables}
    (root / "model.json").write_text(json.dumps(model))
    result = mcp_server.database_workflow("generate-tests", "model.json")
    assert result["request_satisfied"]
    plan = result["result"]
    if kind == "boolean":
        assert plan["unsupported"][0]["kind"] == "foreign-key"
        assert not any(c["kind"] == "missing-parent" for c in plan["cases"])
    else:
        assert not plan["unsupported"]
        assert any(c["expected_sqlstate"] == "23503" for c in plan["cases"])


@pytest.mark.parametrize("source", [None, "", "\0", "s" * 4097])
def test_source_path_shape_is_validated_before_capture(source):
    result = mcp_server.database_workflow("design", source)
    assert not result["request_satisfied"]


@pytest.mark.parametrize("model", ["", [], "x" * 257, "bad\0model"])
def test_test_model_shape_is_validated(model):
    with pytest.raises(ValueError, match="model identifier"):
        GenerationRequest("source", "java", "openai", model=model)


@pytest.mark.parametrize("document", [{"model": {}, "unknown": True}, {"model": 4}, {}])
def test_unknown_envelopes_and_invalid_model_are_not_review(project, document):
    root, _ = project
    (root / "model.json").write_text(json.dumps(document))
    assert not mcp_server.database_workflow("validate", "model.json")["request_satisfied"]


def test_duplicate_requirement_associations_are_rejected(project):
    root, document = project
    document["requirement_bindings"] *= 2
    (root / "model.json").write_text(json.dumps(document))
    result = mcp_server.database_workflow("design", "model.json")
    assert not result["request_satisfied"] and "duplicate" in result["message"]


def test_provider_permission_is_required_by_service_not_only_adapter(project, monkeypatch):
    from pipeline.test_generation_workflow import generate_tests
    # A caller cannot reach a provider through a context with only read authority.
    monkeypatch.setattr(llm, "_chat_fn", lambda *a: pytest.fail("provider selected"))
    context = WorkflowContext.for_cli(("workspace_read",))
    with pytest.raises(MCPPolicyViolation):
        generate_tests(GenerationRequest("source", "rust", "ollama"), context)


def test_generation_admission_denial_stops_dispatch(project, monkeypatch):
    denied = authorize_mcp_invocation("missing", mode="generate", language="rust", backend="none", effects=())
    monkeypatch.setattr(mcp_server, "authorize_mcp_invocation", lambda *a, **kw: denied)
    monkeypatch.setattr(llm, "_chat_fn", lambda *a: pytest.fail("provider selected"))
    assert mcp_server.generate_tests("source", "rust", "ollama")["status"] == "ISOLATION_UNSUPPORTED"
    assert mcp_server.database_workflow("design", "model.json")["status"] == "ISOLATION_UNSUPPORTED"


def test_generate_tests_does_not_require_supported_normalization(project):
    root, document = project
    model = document["model"]
    table = model["tables"][-1]
    # Design constraints remain usable when richer dependency analysis is unsupported.
    table["fds"].append({"left": [c["name"] for c in table["columns"] if c["name"] != table["pk"][0]],
                         "right": [table["pk"][0]]})
    (root / "model.json").write_text(json.dumps(model))
    assert not mcp_server.database_workflow("normalize", "model.json")["request_satisfied"]
    assert mcp_server.database_workflow("generate-tests", "model.json")["request_satisfied"]


def test_test_generation_publication_keeps_proposals_as_no_proof(project, monkeypatch):
    root, _ = project
    (root / "source").write_text("pub fn value() {}")
    monkeypatch.setattr(llm, "_chat_fn", lambda _: lambda *args: ("```rust\n#[test] fn value_test() {}\n```", "fixture", {}))
    result = mcp_server.generate_tests("source", "rust", "ollama", publish=True)
    assert result["request_satisfied"] and result["claim"] == "NO_PROOF"
    assert result["publication"]["status"] == "COMMITTED"
    assert result["receipt"]["workflow"] == "test-generation"
    assert not result["receipt"]["tests_executed"]


def test_smaller_provider_budget_and_invalid_configuration_fail_closed(project, monkeypatch):
    from pipeline.test_generation_workflow import generate_tests
    from pipeline.mcp_provider_policy import resolve_test_generation_model
    # Lower budgets attenuate the response allowance rather than widening it.
    root, _ = project
    (root / "source").write_text("pub fn value() {}")
    request = GenerationRequest("source", "rust", "ollama")
    context = WorkflowContext.for_cli(request.required_effects(), resource_budget={"max_provider_response_bytes": 10})
    monkeypatch.setattr(llm, "_chat_fn", lambda _: lambda *args: ("```rust\n#[test] fn value_test() {}\n```", "fixture", {}))
    with pytest.raises(ValueError, match="excessive response"):
        generate_tests(request, context)
    with pytest.raises(MCPPolicyViolation):
        resolve_test_generation_model("unapproved", None)
