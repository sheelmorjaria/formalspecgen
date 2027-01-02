"""Opt-in mandatory installed CLI/MCP acceptance, requiring no external engine."""

import asyncio
import base64
import json
import os
from pathlib import Path
import subprocess
import pytest
from pipeline.generation_workflows import sha256
from scripts.action_acceptance_cases import fixtures


def test_installed_complete_action_transport(tmp_path):
    if os.getenv("FORMALSPECGEN_REQUIRE_ACTION_ACCEPTANCE") != "1":
        pytest.skip("explicit installed full-action transport qualification required")
    python = os.environ["FORMALSPECGEN_ACTION_ACCEPTANCE_PYTHON"]
    server = os.environ["FORMALSPECGEN_ACTION_ACCEPTANCE_SERVER"]
    root = Path(os.environ["FORMALSPECGEN_ACTION_ACCEPTANCE_DIR"])
    root.mkdir(parents=True, exist_ok=True)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    for name in ("pipeline.py", "sitecustomize.py"):
        (workspace / name).write_text("raise AssertionError('workspace code imported')")
    files, contracts = fixtures()
    for name, raw in files.items():
        (workspace / name).write_bytes(raw)
    environment = {
        k: v
        for k, v in os.environ.items()
        if k
        not in (
            "PYTHONPATH",
            "PYTHONHOME",
            "FORMALSPECGEN_PARI_ENGINE",
            "FORMALSPECGEN_PARI_NODE",
            "NODE_OPTIONS",
            "NODE_PATH",
        )
    }
    environment.update(
        FORMALSPECGEN_MCP_OUTPUT_ROOT="output", FORMALSPECGEN_MCP_STRICT_JAVA_ONLY="1"
    )
    records = []
    schemas = {}

    def retain(value, interface, contract, invocation):
        assert (
            value["status"] == contract["status"]
            and value["request_satisfied"] is contract["satisfied"]
        ), value
        assert value["claim"] == "NO_PROOF"
        artifacts = {}
        if "finding" in contract:
            assert value["result"]["analysis"]["finding"] == contract["finding"]
            assert (
                value["result"]["execution"] is None
                and not value["result"]["pari_executed"]
            )
            assert value["publication"]["status"] == "COMMITTED"
            for key, binding in value["publication"]["artifacts"].items():
                raw = Path(binding["path"]).read_bytes()
                assert sha256(raw) == binding["sha256"]
                dest = root / (interface + "-" + contract["name"]) / key
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(raw)
                artifacts[str(dest.relative_to(root))] = sha256(raw)
        else:
            assert value["code"] == contract["code"] and not value.get("publication")
        records.append(
            {
                "name": contract["name"],
                "interface": interface,
                "result": value,
                "invocation": invocation,
                "artifacts": artifacts,
            }
        )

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
                for contract in contracts:
                    arguments = contract["arguments"]
                    response = await session.call_tool("analyse_projection", arguments)
                    assert not response.isError, response
                    remote = json.loads(response.content[0].text)
                    retain(
                        remote,
                        "mcp",
                        contract,
                        {"tool": "analyse_projection", "arguments": arguments},
                    )
                    command = [
                        python,
                        "-I",
                        "-m",
                        "pipeline.cli",
                        "reason",
                        arguments["operation"],
                        arguments["source"],
                        "--expected-input-sha256",
                        arguments["expected_input_sha256"],
                        "--json",
                        "-",
                    ]
                    if arguments["publish"]:
                        command.append("--publish")
                    process = subprocess.run(
                        command,
                        cwd=workspace,
                        env=environment,
                        capture_output=True,
                        text=True,
                        timeout=45,
                    )
                    assert process.returncode == (0 if contract["satisfied"] else 1), (
                        process.stdout + process.stderr
                    )
                    envelope = json.loads(process.stdout)
                    local = envelope["result"]
                    retain(
                        local,
                        "cli",
                        contract,
                        {
                            "command": command,
                            "exit_code": process.returncode,
                            "response": envelope,
                        },
                    )
                    if "finding" in contract:
                        assert local["result"] == remote["result"]

    asyncio.run(exercise())
    repository = Path(__file__).resolve().parents[1]
    record = {
        "schema": "formalspecgen-complete-action-acceptance-v1",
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
        "inputs": {name: base64.b64encode(raw).decode() for name, raw in files.items()},
        "cases": records,
    }
    (root / "acceptance.json").write_text(json.dumps(record, indent=2) + "\n")
