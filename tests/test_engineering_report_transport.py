"""Actual installed report transport consumes self-contained retained runs, never Node."""

import asyncio
import json
import os
from pathlib import Path
import shutil
import subprocess
import pytest
from pipeline.generation_workflows import sha256
from scripts.consumer_acceptance_cases import fixtures
from scripts.engineering_report_cases import CONTRACTS, prepare


def test_installed_engineering_evidence_report(tmp_path):
    if os.getenv("FORMALSPECGEN_REQUIRE_REPORT_ACCEPTANCE") != "1":
        pytest.skip("explicit installed retained-report qualification required")
    python = os.environ["FORMALSPECGEN_REPORT_ACCEPTANCE_PYTHON"]
    server = os.environ["FORMALSPECGEN_REPORT_ACCEPTANCE_SERVER"]
    source = Path(os.environ["FORMALSPECGEN_CONSUMER_ACCEPTANCE_DIR"])
    root = Path(os.environ["FORMALSPECGEN_REPORT_ACCEPTANCE_DIR"])
    root.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source, root / "source-consumers")
    source_record = json.loads((source / "acceptance.json").read_bytes())
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    files, _ = fixtures()
    for name in ("catalogue.json", "table.json"):
        (workspace / name).write_bytes(files[name])
    (workspace / "stale-table.json").write_bytes(files["table.json"] + b" ")
    for name in ("pipeline.py", "sitecustomize.py"):
        (workspace / name).write_text("raise AssertionError('workspace code imported')")
    arguments = {}
    for contract in CONTRACTS:
        case = next(
            c
            for c in source_record["cases"]
            if c["interface"] == "mcp" and c["name"] == contract["source"]
        )
        raws = {}
        for name, digest in case["artifacts"].items():
            raw = (source / name).read_bytes()
            assert sha256(raw) == digest
            raws[Path(name).name] = raw
        current = prepare(raws, contract["name"])
        directory = workspace / "runs" / contract["name"]
        directory.mkdir(parents=True)
        for name, raw in current.items():
            (directory / name).write_bytes(raw)
        arguments[contract["name"]] = {
            "operation": "report",
            "source": "catalogue.json",
            "rules": "stale-table.json"
            if contract["name"] == "stale"
            else "table.json",
            "publish": True,
            "consumer_evidence": "runs/" + contract["name"] + "/manifest.json",
            "expected_consumer_evidence_sha256": "0" * 64
            if contract["name"] == "digest"
            else sha256(current["manifest.json"]),
        }
    env = {
        k: v
        for k, v in os.environ.items()
        if k
        not in (
            "PYTHONPATH",
            "PYTHONHOME",
            "FORMALSPECGEN_CONSUMER_NODE",
            "FORMALSPECGEN_PARI_ENGINE",
            "FORMALSPECGEN_PARI_NODE",
            "NODE_OPTIONS",
            "NODE_PATH",
        )
    }
    env.update(
        FORMALSPECGEN_MCP_OUTPUT_ROOT="reports", FORMALSPECGEN_MCP_STRICT_JAVA_ONLY="1"
    )
    cases = []
    schemas = {}

    def retain(value, interface, contract, call):
        valid = "recorded" in contract
        assert value["claim"] == "NO_PROOF" and value["request_satisfied"] is valid, (
            value
        )
        artifacts = {}
        if valid:
            assert (
                value["status"] == "ENGINEERING_EVIDENCE_REPORT"
                and value["result"]["tests_executed"] is False
            )
            assert (
                value["result"]["retained_consumer"]["recorded_status"]
                == contract["recorded"]
            )
            assert value["publication"]["status"] == "COMMITTED"
            for key, binding in value["publication"]["artifacts"].items():
                raw = Path(binding["path"]).read_bytes()
                assert sha256(raw) == binding["sha256"]
                name = interface + "-" + contract["name"] + "/" + key
                dest = root / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(raw)
                artifacts[name] = sha256(raw)
        else:
            assert (
                value["status"] == "GENERATION_FAILED"
                and value["code"] == contract["error"]
                and not value.get("publication")
            ), value
        cases.append(
            {
                "name": contract["name"],
                "interface": interface,
                "arguments": arguments[contract["name"]],
                "result": value,
                "invocation": call,
                "artifacts": artifacts,
            }
        )

    async def exercise():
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
                        if t.name == "engineering_workflow"
                    }
                )
                for contract in CONTRACTS:
                    args = arguments[contract["name"]]
                    response = await session.call_tool("engineering_workflow", args)
                    assert not response.isError, response
                    remote = json.loads(response.content[0].text)
                    retain(
                        remote,
                        "mcp",
                        contract,
                        {"tool": "engineering_workflow", "arguments": args},
                    )
                    command = [
                        python,
                        "-I",
                        "-m",
                        "pipeline.cli",
                        "engineering",
                        "report",
                        args["source"],
                        "--rules",
                        args["rules"],
                        "--consumer-evidence",
                        args["consumer_evidence"],
                        "--expected-consumer-evidence-sha256",
                        args["expected_consumer_evidence_sha256"],
                        "--publish",
                        "--json",
                        "-",
                    ]
                    process = subprocess.run(
                        command,
                        cwd=workspace,
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=45,
                    )
                    assert process.returncode == (0 if "recorded" in contract else 1), (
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
                    if "recorded" in contract:
                        assert local["result"] == remote["result"]

    asyncio.run(exercise())
    repo = Path(__file__).resolve().parents[1]
    record = {
        "schema": "formalspecgen-engineering-report-acceptance-v1",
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
        "source_acceptance_sha256": sha256(
            (root / "source-consumers/acceptance.json").read_bytes()
        ),
        "cases": cases,
    }
    (root / "acceptance.json").write_text(json.dumps(record, indent=2) + "\n")
