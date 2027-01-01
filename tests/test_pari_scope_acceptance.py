"""Opt-in real operator-asset qualification. A skip is never acceptance evidence."""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess

import pytest
from pipeline.pari_scope.models import example


def test_real_pinned_scope19_cli_mcp(tmp_path):
    if os.getenv("FORMALSPECGEN_REQUIRE_PARI_ACCEPTANCE") != "1":
        pytest.skip(
            "explicit Pari qualification requires operator-supplied pinned engine/runtime and strict sandbox"
        )
    python = os.environ.get("FORMALSPECGEN_PARI_ACCEPTANCE_PYTHON")
    server = os.environ.get("FORMALSPECGEN_PARI_ACCEPTANCE_SERVER")
    assert python and server, (
        "required acceptance needs an explicit installed interpreter/server"
    )
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "pipeline.py").write_text(
        "raise AssertionError('workspace code imported')"
    )
    (workspace / "sitecustomize.py").write_text(
        "raise AssertionError('workspace startup imported')"
    )
    model = example().model_dump(mode="json")
    (workspace / "hidden.json").write_text(json.dumps(model))
    restored = {**model, "allowed": model["operators"]}
    (workspace / "restored.json").write_text(json.dumps(restored))
    weighted = {**model, "weights": [1, 2, 3, 4, 5, 6, 7, 8]}
    (workspace / "weighted.json").write_text(json.dumps(weighted))
    empty = {**model, "operators": [], "allowed": [], "worlds": [], "weights": None}
    (workspace / "empty.json").write_text(json.dumps(empty))
    sparse = {
        **model,
        "operators": ["A", "B", "C"],
        "allowed": [],
        "worlds": [
            {"id": "Zero", "bits": "000", "target": 0},
            {"id": "Left", "bits": "110", "target": 1},
            {"id": "Right", "bits": "101", "target": 1},
        ],
    }
    (workspace / "sparse.json").write_text(json.dumps(sparse))
    maximum = {
        **model,
        "operators": ["V" + str(i) for i in range(8)],
        "allowed": [],
        "weights": [1000000] * 256,
        "worlds": [
            {
                "id": "W" + str(i),
                "bits": format(i, "08b"),
                "target": format(i, "08b").count("1") % 2,
            }
            for i in range(256)
        ],
    }
    (workspace / "maximum.json").write_text(json.dumps(maximum))
    environment = {
        k: v
        for k, v in os.environ.items()
        if k not in ("PYTHONPATH", "PYTHONHOME", "NODE_OPTIONS", "NODE_PATH")
    }
    environment.update(
        FORMALSPECGEN_MCP_OUTPUT_ROOT="output", FORMALSPECGEN_MCP_STRICT_JAVA_ONLY="1"
    )
    evidence = Path(
        os.environ.get("FORMALSPECGEN_PARI_ACCEPTANCE_DIR", str(tmp_path / "evidence"))
    )
    evidence.mkdir(parents=True, exist_ok=True)
    cases = []
    schemas = {}

    def check(value, interface, name, expected_status, satisfied, invocation):
        assert (
            value["status"] == expected_status
            and value["request_satisfied"] is satisfied
        ), value
        assert value["claim"] == "NO_PROOF"
        assert (
            not value["result"]["invocation_authorized"]
            and not value["result"]["source_refinement_proved"]
        )
        artifacts = {}
        publication = value.get("publication")
        if publication:
            assert publication["status"] == "COMMITTED"
            for key, record in publication["artifacts"].items():
                content = Path(record["path"]).read_bytes()
                assert hashlib.sha256(content).hexdigest() == record["sha256"]
                destination = evidence / (interface + "-" + name) / key
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(content)
                artifacts[str(destination.relative_to(evidence))] = record["sha256"]
        observation = value["result"].get("execution")
        if observation:
            assert observation["policy_compliance"] == "ENFORCED"
            if satisfied or name == "empty":
                assert (
                    observation["status"] == "COMPLETED"
                    and observation["exit_code"] == 0
                )
                assert (
                    not observation["timed_out"] and not observation["output_truncated"]
                )
                assert (
                    value["result"]["analysis"]["reference_check"]["status"]
                    == "MATCHED"
                )
        cases.append(
            {
                "name": name,
                "interface": interface,
                "result": value,
                "artifacts": artifacts,
                "invocation": invocation,
            }
        )

    async def run():
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        async with stdio_client(
            StdioServerParameters(
                command=python,
                args=["-I", "-u", server],
                env=environment,
                cwd=str(workspace),
            )
        ) as (reader, writer):
            async with ClientSession(reader, writer) as session:
                await session.initialize()
                tools = await session.list_tools()
                schemas.update(
                    {
                        t.name: t.inputSchema
                        for t in tools.tools
                        if t.name == "analyse_projection"
                    }
                )

                async def pair(name, operation, source, status, satisfied):
                    arguments = {
                        "operation": operation,
                        "source": source,
                        "publish": True,
                    }
                    response = await session.call_tool("analyse_projection", arguments)
                    assert not response.isError, response
                    remote = json.loads(response.content[0].text)
                    check(
                        remote,
                        "mcp",
                        name,
                        status,
                        satisfied,
                        {"tool": "analyse_projection", "arguments": arguments},
                    )
                    process = subprocess.run(
                        [
                            python,
                            "-I",
                            "-m",
                            "pipeline.cli",
                            "reason",
                            operation,
                            source,
                            "--publish",
                            "--json",
                            "-",
                        ],
                        cwd=workspace,
                        env=environment,
                        capture_output=True,
                        text=True,
                        timeout=60,
                    )
                    assert process.returncode == (0 if satisfied else 1), (
                        process.stdout + process.stderr
                    )
                    envelope = json.loads(process.stdout)
                    local = envelope["result"]
                    check(
                        local,
                        "cli",
                        name,
                        status,
                        satisfied,
                        {
                            "command": process.args,
                            "exit_code": process.returncode,
                            "response": envelope,
                        },
                    )
                    assert local["result"].get("analysis") == remote["result"].get(
                        "analysis"
                    )
                    if satisfied:
                        assert local["result"]["audit"] == remote["result"]["audit"]
                        assert (
                            local["result"]["engine"] == remote["result"]["engine"]
                            and local["result"]["runtime"]
                            == remote["result"]["runtime"]
                        )
                    return remote

                hidden = await pair(
                    "hidden", "project", "hidden.json", "PROJECTION_ANALYSED", True
                )
                assert hidden["result"]["analysis"]["minimal_extensions"] == [["Hold"]]
                assert hidden["result"]["analysis"]["witness"] == {
                    "yes": "W6",
                    "no": "W7",
                    "signature": "11",
                }
                restored = await pair(
                    "restored", "project", "restored.json", "PROJECTION_ANALYSED", True
                )
                assert restored["result"]["analysis"]["decision_preserving"] is True
                await pair(
                    "weighted", "project", "weighted.json", "PROJECTION_ANALYSED", True
                )
                await pair("empty", "project", "empty.json", "NO_CASES", False)
                sparse_result = await pair(
                    "sparse", "project", "sparse.json", "PROJECTION_ANALYSED", True
                )
                assert sparse_result["result"]["analysis"]["minimal_extensions"] == [
                    ["A"],
                    ["B", "C"],
                ]
                maximum_result = await pair(
                    "maximum", "project", "maximum.json", "PROJECTION_ANALYSED", True
                )
                assert maximum_result["result"]["analysis"]["minimal_extensions"] == [
                    maximum["operators"]
                ]

                original = Path(
                    next(
                        r["path"]
                        for k, r in hidden["publication"]["artifacts"].items()
                        if k.endswith("/pari-audit.json")
                    )
                ).read_bytes()
                (workspace / "audit.json").write_bytes(original)
                replayed = await pair(
                    "replay", "replay", "audit.json", "AUDIT_REPLAYED", True
                )
                assert (
                    replayed["result"]["audit"]["sha256"]
                    == hashlib.sha256(original).hexdigest()
                )
                (workspace / "sorted.json").write_text(
                    json.dumps(
                        json.loads(original), sort_keys=True, separators=(",", ":")
                    )
                )
                await pair(
                    "key-order", "replay", "sorted.json", "EXECUTION_FAILED", False
                )
                (workspace / "duplicate.json").write_text(
                    original.decode()[:-1] + ',"n":8}'
                )
                response = await session.call_tool(
                    "analyse_projection",
                    {
                        "operation": "replay",
                        "source": "duplicate.json",
                        "publish": True,
                    },
                )
                duplicate = json.loads(response.content[0].text)
                assert (
                    not duplicate["request_satisfied"]
                    and "Duplicate JSON" in duplicate["message"]
                )
                cases.append(
                    {
                        "name": "duplicate-json",
                        "interface": "mcp",
                        "result": duplicate,
                        "artifacts": {},
                        "invocation": {
                            "tool": "analyse_projection",
                            "arguments": {
                                "operation": "replay",
                                "source": "duplicate.json",
                                "publish": True,
                            },
                        },
                    }
                )
                response = await session.call_tool(
                    "analyse_projection",
                    {
                        "operation": "project",
                        "source": "hidden.json",
                        "publish": True,
                        "expected_input_sha256": "0" * 64,
                    },
                )
                stale = json.loads(response.content[0].text)
                assert not stale["request_satisfied"]
                cases.append(
                    {
                        "name": "stale-source",
                        "interface": "mcp",
                        "result": stale,
                        "artifacts": {},
                        "invocation": {
                            "tool": "analyse_projection",
                            "arguments": {
                                "operation": "project",
                                "source": "hidden.json",
                                "publish": True,
                                "expected_input_sha256": "0" * 64,
                            },
                        },
                    }
                )

    asyncio.run(run())
    repository = Path(__file__).resolve().parents[1]
    report = {
        "schema": "formalspecgen-pari-scope19-acceptance-v2",
        "revision": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=repository, text=True
        ).strip(),
        "tree": subprocess.check_output(
            ["git", "rev-parse", "HEAD^{tree}"], cwd=repository, text=True
        ).strip(),
        "working_tree_clean": not bool(
            subprocess.check_output(
                ["git", "status", "--porcelain"], cwd=repository, text=True
            ).strip()
        ),
        "schemas": schemas,
        "installed_python": python,
        "installed_server": server,
        "inputs": {
            p.name: {
                "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                "base64": base64.b64encode(p.read_bytes()).decode(),
            }
            for p in workspace.glob("*.json")
        },
        "claim": "NO_PROOF",
        "scope": "operator-provisioned-local-or-CI; no implicit qualification from skipped tests",
        "cases": cases,
    }
    (evidence / "acceptance.json").write_text(json.dumps(report, indent=2) + "\n")


def test_real_rules_projection_handoff(tmp_path):
    """Mandatory when provisioned: installed preparation -> separately admitted engine."""
    if os.getenv("FORMALSPECGEN_REQUIRE_PARI_ACCEPTANCE") != "1":
        pytest.skip(
            "requires explicitly provisioned pinned Pari assets and installed transport"
        )
    from pipeline.generation_workflows import encoded, sha256

    repository = Path(__file__).resolve().parents[1]
    python = os.environ["FORMALSPECGEN_PARI_ACCEPTANCE_PYTHON"]
    server = os.environ["FORMALSPECGEN_PARI_ACCEPTANCE_SERVER"]
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "pipeline.py").write_text("raise AssertionError('workspace imported')")
    (workspace / "sitecustomize.py").write_text(
        "raise AssertionError('workspace imported')"
    )
    example = repository / "examples/rules-projection"
    table = (example / "table.json").read_bytes()
    hidden = (example / "spec.json").read_bytes()
    restored = json.loads(hidden)
    restored["allowed"].append("Enough")
    restored = encoded(restored)
    inputs = {"table.json": table, "spec.json": hidden, "restored.json": restored}
    for name, raw in inputs.items():
        (workspace / name).write_bytes(raw)
    root = Path(os.environ["FORMALSPECGEN_PARI_ACCEPTANCE_DIR"]) / "rules-handoff"
    root.mkdir(parents=True, exist_ok=True)
    environment = {
        k: v
        for k, v in os.environ.items()
        if k not in ("PYTHONPATH", "PYTHONHOME", "NODE_PATH", "NODE_OPTIONS")
    }
    environment.update(
        FORMALSPECGEN_MCP_OUTPUT_ROOT="output", FORMALSPECGEN_MCP_STRICT_JAVA_ONLY="1"
    )
    cases = []
    schemas = {}

    def retain(result, prefix, invocation):
        assert result["request_satisfied"] and result["claim"] == "NO_PROOF", result
        assert result["publication"]["status"] == "COMMITTED"
        artifacts = {}
        for key, record in result["publication"]["artifacts"].items():
            raw = Path(record["path"]).read_bytes()
            assert sha256(raw) == record["sha256"]
            output = root / prefix / key
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(raw)
            artifacts[str(output.relative_to(root))] = sha256(raw)
        return {"result": result, "artifacts": artifacts, "invocation": invocation}

    async def exercise():
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        async with stdio_client(
            StdioServerParameters(
                command=python,
                args=["-I", "-u", server],
                cwd=str(workspace),
                env=environment,
            )
        ) as (reader, writer):
            async with ClientSession(reader, writer) as session:
                await session.initialize()
                schemas.update(
                    {
                        t.name: t.inputSchema
                        for t in (await session.list_tools()).tools
                        if t.name == "analyse_projection"
                    }
                )

                async def call(arguments):
                    response = await session.call_tool("analyse_projection", arguments)
                    assert not response.isError, response
                    return json.loads(response.content[0].text)

                def local(arguments):
                    command = [
                        python,
                        "-I",
                        "-m",
                        "pipeline.cli",
                        "reason",
                        arguments["operation"],
                        arguments["source"],
                        "--publish",
                        "--json",
                        "-",
                    ]
                    if arguments.get("expected_input_sha256"):
                        command += [
                            "--expected-input-sha256",
                            arguments["expected_input_sha256"],
                        ]
                    process = subprocess.run(
                        command,
                        cwd=workspace,
                        env=environment,
                        capture_output=True,
                        text=True,
                        timeout=60,
                    )
                    assert process.returncode == 0, process.stdout + process.stderr
                    envelope = json.loads(process.stdout)
                    return envelope["result"], {
                        "command": command,
                        "exit_code": process.returncode,
                        "response": envelope,
                    }

                for name, source in [
                    ("hidden", "spec.json"),
                    ("restored", "restored.json"),
                ]:
                    for interface in ("mcp", "cli"):
                        arguments = {
                            "operation": "prepare",
                            "source": source,
                            "publish": True,
                        }
                        if interface == "mcp":
                            prepared = await call(arguments)
                            invocation = {
                                "tool": "analyse_projection",
                                "arguments": arguments,
                            }
                        else:
                            prepared, invocation = local(arguments)
                        assert (
                            prepared["status"] == "PROJECTION_PREPARED"
                            and not prepared["result"]["pari_executed"]
                        )
                        if interface == "mcp":
                            assert (
                                "external_execution"
                                not in prepared["mcp_admission"]["granted_effects"]
                            )
                        preparation = retain(
                            prepared, "prepare-" + interface + "-" + name, invocation
                        )
                        following = prepared["next_request"]["arguments"]
                        if interface == "mcp":
                            analysed = await call(following)
                            invocation = {
                                "tool": "analyse_projection",
                                "arguments": following,
                            }
                        else:
                            analysed, invocation = local(following)
                        assert analysed["result"]["analysis"][
                            "decision_preserving"
                        ] is (name == "restored"), analysed
                        assert (
                            analysed["result"]["execution"]["policy_compliance"]
                            == "ENFORCED"
                        )
                        analysis = retain(analysed, interface + "-" + name, invocation)
                        analysis.update(interface=interface, name=name)
                        cases.append(
                            {
                                "name": name,
                                "interface": interface,
                                "preparation": preparation,
                                "analysis": analysis,
                            }
                        )

    asyncio.run(exercise())
    record = {
        "schema": "formalspecgen-rules-projection-acceptance-v1",
        "revision": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=repository, text=True
        ).strip(),
        "tree": subprocess.check_output(
            ["git", "rev-parse", "HEAD^{tree}"], cwd=repository, text=True
        ).strip(),
        "working_tree_clean": not bool(
            subprocess.check_output(
                ["git", "status", "--porcelain"], cwd=repository, text=True
            ).strip()
        ),
        "installed_python": python,
        "installed_server": server,
        "schemas": schemas,
        "inputs": {n: base64.b64encode(raw).decode() for n, raw in inputs.items()},
        "cases": cases,
    }
    (root / "acceptance.json").write_text(json.dumps(record, indent=2) + "\n")
