# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Loopback UI, stdin CLI and opt-in MCP companion for database design."""

from __future__ import annotations

import argparse
import inspect
import json
import secrets
import shutil
import subprocess
import sys
from contextlib import suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .db_model import FORMAT, MAX_BYTES, WEB, decode, operations

CACHE = Path.home() / ".cache" / "formalspecgen" / "db" / "0.6.4-1.2026.10"
CSP = ("default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; style-src-attr 'unsafe-hashes' 'sha256-HKUd5PpYnXidtaGPY/HUnPf7XvJnSuJMqusXttreQC0='; "
       "img-src 'self' blob: data:; connect-src 'self'; worker-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
ENDPOINTS = {
    "example": "Return a sample retail project with keys and dependencies.",
    "design": "Check a project, optionally replacing its tables from editable PlantUML. Return diagrams and DDL.",
    "build": "Normalize project and generate the design report, with optional structured seed rows and review notes.",
    "draft": "Send the brief to the configured provider to suggest requirements and a model.",
    "explain": "Send the model and computed changes to the configured provider for review notes.",
    "synthesize": "Send schema and requirements to the configured provider for fictional rows. Validate them locally.",
}


def mcp_server(provider=None):
    from mcp.server.fastmcp import FastMCP

    server = FastMCP("FormalSpecGen Database Studio")
    actions = operations(provider)

    def example() -> dict:
        return actions["example"]()

    def design(model: dict, source: str | None = None) -> dict:
        return actions["design"](model, source)

    def build(model: dict, rows: dict | None = None, notes: list[str] | None = None) -> dict:
        return actions["build"](model, rows, notes)

    def draft(problem: str) -> dict:
        return actions["draft"](problem)

    def explain(model: dict) -> dict:
        return actions["explain"](model)

    def synthesize(model: dict) -> dict:
        return actions["synthesize"](model)

    for tool in (example, design, build, draft, explain, synthesize):
        name = tool.__name__
        if name in actions:
            server.add_tool(tool, name="db_" + name, description=ENDPOINTS[name])
    return server


def assets(install=False):
    if install:
        CACHE.mkdir(parents=True, exist_ok=True)
        for name in ("package.json", "package-lock.json"):
            shutil.copyfile(WEB / name, CACHE / name)
        subprocess.run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
                       cwd=CACHE, check=True, timeout=300)
    local = WEB / "node_modules"
    packages = local if local.is_dir() and not install else CACHE / "node_modules"
    pg = packages / "@electric-sql" / "pglite" / "dist"
    uml = packages / "@plantuml" / "core"
    if not (pg / "pglite.wasm").is_file() or not (uml / "plantuml.js").is_file():
        raise ValueError("Missing browser assets. Run serve --install-assets once with npm installed.")
    files = {"/": WEB / "index.html"}
    for name in ("studio.js", "style.css", "sql-worker.js"):
        files["/" + name] = WEB / name
    for path in pg.iterdir():
        if path.suffix in {".js", ".wasm", ".data"}:
            files["/pg/" + path.name] = path
    for name in ("plantuml.js", "viz-global.js", "emoji.js", "openiconic.js", "themes.js"):
        files["/uml/" + name] = uml / name
    return files


def make_server(port=0, provider=None, install=False, *, asset_files=None, action_table=None):
    files = assets(install) if asset_files is None else asset_files
    actions = operations(provider) if action_table is None else action_table
    token = secrets.token_urlsafe(32)
    mime = {".js": "text/javascript", ".css": "text/css", ".html": "text/html",
            ".wasm": "application/wasm", ".data": "application/octet-stream"}

    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, *args):
            pass  # Never log project contents, keys or access URLs.

        def send(self, data, kind="application/json", status=200):
            self.send_response(status)
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store" if kind == "application/json"
                             else "private, max-age=600")
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            # Changing steps can cancel a worker while its WebAssembly is loading.
            with suppress(BrokenPipeError, ConnectionResetError):
                self.wfile.write(data)

        def do_GET(self):
            file = files.get(self.path)
            if self.headers.get("Host") != host or file is None:
                return self.send_error(404)
            self.send(file.read_bytes(), mime[file.suffix])

        def do_POST(self):
            if (self.headers.get("Host") != host or
                    self.headers.get("Origin") != "http://" + host or
                    self.headers.get("Content-Type") != "application/json" or
                    not secrets.compare_digest(self.headers.get("X-Studio", "").encode(),
                                               token.encode())):
                return self.send_error(403)
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= MAX_BYTES:
                    raise ValueError("Invalid request size")
                data = decode(self.rfile.read(size))
                if self.path != "/api" or not isinstance(data, dict):
                    raise ValueError("Expected a database studio request")
                name = data.pop("action", None)
                if not isinstance(name, str) or name not in actions:
                    raise ValueError("Operation unavailable. AI requires an explicit --provider.")
                action = actions[name]
                inspect.signature(action).bind(**data)
                result = action(**data)
                self.send(json.dumps({"result": result, "provider": provider},
                                     ensure_ascii=False, allow_nan=False).encode())
            except (ValueError, TypeError) as exc:
                self.send(json.dumps({"error": str(exc)}).encode(), status=400)

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    host = f"127.0.0.1:{server.server_port}"
    return server, f"http://{host}/#{token}"


def main(argv=None):
    parser = argparse.ArgumentParser(prog="formalspecgen-db", description=__doc__)
    subs = parser.add_subparsers(dest="op", required=True)
    for name, help_text in {**ENDPOINTS, "serve": "Open the local browser workbench.",
                            "mcp": "Run the optional stdio companion."}.items():
        p = subs.add_parser(name, help=help_text)
        if name in {"draft", "explain", "synthesize", "serve", "mcp"}:
            p.add_argument("--provider", choices=("openai", "ollama", "glm"),
                           required=name not in {"serve", "mcp"},
                           help="Enable explicit AI calls to this configured provider.")
        if name == "serve":
            p.add_argument("--port", type=int, default=0)
            p.add_argument("--install-assets", action="store_true",
                           help="Download the locked browser packages with npm ci.")
    args = parser.parse_args(argv)
    provider = getattr(args, "provider", None)
    try:
        if args.op == "serve":
            server, url = make_server(args.port, provider, args.install_assets)
            with server:
                print(f"Open {url} in a local browser. Press Ctrl+C to stop.", flush=True)
                server.serve_forever()
        elif args.op == "mcp":
            mcp_server(provider).run(transport="stdio")
        else:
            data = {} if args.op == "example" else decode(sys.stdin.buffer.read(MAX_BYTES + 1))
            if not isinstance(data, dict):
                raise ValueError("Expected a JSON object on stdin")
            if args.op in {"build", "design", "explain", "synthesize"}:
                if data.get("format") == FORMAT:
                    # Re-render from structured data. Never trust imported DDL or status.
                    saved = data
                    data = {"model": saved.get("model")}
                    if args.op == "build" and "seed" in saved:
                        try:
                            data["rows"] = saved["seed"]["rows"]
                            data["notes"] = [text for stage in saved["stages"]
                                             for text in stage.get("commentary", [])] or None
                        except (KeyError, AttributeError, TypeError) as exc:
                            raise ValueError("Invalid saved project") from exc
                elif "model" not in data:
                    data = {"model": data}
            result = operations(provider)[args.op](**data)
            print(json.dumps(result, ensure_ascii=False, allow_nan=False))
    except KeyboardInterrupt:
        return 130
    except (TypeError, ValueError, OSError, ImportError, OverflowError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
