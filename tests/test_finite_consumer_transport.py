"""Opt-in real installed CLI/MCP conformance through enforced Node isolation."""

import asyncio
import base64
import json
import os
from pathlib import Path
import subprocess
import pytest
from pipeline.generation_workflows import sha256
from scripts.consumer_acceptance_cases import fixtures


def test_installed_finite_consumer_transport(tmp_path):
    if os.getenv("FORMALSPECGEN_REQUIRE_CONSUMER_ACCEPTANCE") != "1":
        pytest.skip(
            "explicit installed, provisioned finite consumer qualification required"
        )
    python = os.environ["FORMALSPECGEN_CONSUMER_ACCEPTANCE_PYTHON"]
    server = os.environ["FORMALSPECGEN_CONSUMER_ACCEPTANCE_SERVER"]
    root = Path(os.environ["FORMALSPECGEN_CONSUMER_ACCEPTANCE_DIR"])
    root.mkdir(parents=True, exist_ok=True)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    for name in ("pipeline.py", "sitecustomize.py"):
        (workspace / name).write_text("raise AssertionError('workspace import')")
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
            "NODE_OPTIONS",
            "NODE_PATH",
            "FORMALSPECGEN_PARI_ENGINE",
            "FORMALSPECGEN_PARI_NODE",
        )
    }
    environment.update(
        FORMALSPECGEN_MCP_OUTPUT_ROOT="output", FORMALSPECGEN_MCP_STRICT_JAVA_ONLY="1"
    )
    records = []
    schemas = {}

    async def call(args, env):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        async with stdio_client(
            StdioServerParameters(
                command=python, args=["-I", "-u", server], cwd=str(workspace), env=env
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
                reply = await session.call_tool("analyse_projection", args)
                assert not reply.isError, reply
                return json.loads(reply.content[0].text)

    for interface in ("mcp", "cli"):
        continuation = None
        for contract in contracts:
            args = dict(
                continuation
                if contract["name"] == "generated"
                else contract["arguments"]
            )
            env = dict(environment)
            if contract["name"] == "unavailable":
                env.pop("FORMALSPECGEN_CONSUMER_NODE", None)
            if interface == "mcp":
                value = asyncio.run(call(args, env))
                invocation = {"tool": "analyse_projection", "arguments": args}
            else:
                command = [
                    python,
                    "-I",
                    "-m",
                    "pipeline.cli",
                    "reason",
                    args["operation"],
                    args["source"],
                    "--json",
                    "-",
                    "--expected-input-sha256",
                    args["expected_input_sha256"],
                ]
                if args["publish"]:
                    command += ["--publish"]
                if args.get("consumer"):
                    command += [
                        "--consumer",
                        args["consumer"],
                        "--expected-consumer-sha256",
                        args["expected_consumer_sha256"],
                    ]
                process = subprocess.run(
                    command,
                    cwd=workspace,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=45,
                )
                assert process.returncode == (0 if contract["satisfied"] else 1), (
                    process.stdout + process.stderr
                )
                envelope = json.loads(process.stdout)
                value = envelope["result"]
                invocation = {
                    "command": command,
                    "exit_code": process.returncode,
                    "response": envelope,
                }
            assert (
                value["status"] == contract["status"]
                and value["request_satisfied"] is contract["satisfied"]
            ), value
            assert value["claim"] == "NO_PROOF"
            if contract["name"] == "generate":
                continuation = value["next_request"]["arguments"]
            artifacts = {}
            if value.get("publication"):
                assert value["publication"]["status"] == "COMMITTED"
                for key, binding in value["publication"]["artifacts"].items():
                    raw = Path(binding["path"]).read_bytes()
                    assert sha256(raw) == binding["sha256"]
                    name = interface + "-" + contract["name"] + "/" + key
                    dest = root / name
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(raw)
                    artifacts[name] = sha256(raw)
            records.append(
                {
                    "name": contract["name"],
                    "interface": interface,
                    "arguments": args,
                    "invocation": invocation,
                    "result": value,
                    "artifacts": artifacts,
                }
            )
    repo = Path(__file__).resolve().parents[1]
    record = {
        "schema": "formalspecgen-finite-consumer-acceptance-v1",
        "revision": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=repo, text=True
        ).strip(),
        "tree": subprocess.check_output(
            ["git", "rev-parse", "HEAD^{tree}"], cwd=repo, text=True
        ).strip(),
        "working_tree_clean": not subprocess.check_output(
            ["git", "status", "--porcelain"], cwd=repo, text=True
        ).strip(),
        "installed_python": python,
        "installed_server": server,
        "schemas": schemas,
        "inputs": {n: base64.b64encode(raw).decode() for n, raw in files.items()},
        "cases": records,
    }
    (root / "acceptance.json").write_text(json.dumps(record, indent=2) + "\n")
