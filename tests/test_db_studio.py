# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Database design transports, including a real loopback session without npm."""
import asyncio
from http.client import HTTPConnection
from io import BytesIO
import json
from threading import Thread
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock
from urllib.parse import urlsplit

import pytest

from pipeline import db_model, db_studio as studio, llm


def _browser_packages(root):
    pg = root / "node_modules" / "@electric-sql" / "pglite" / "dist"
    uml = root / "node_modules" / "@plantuml" / "core"
    for path in (pg, uml):
        path.mkdir(parents=True)
    for name in ("index.js", "pglite.wasm", "pglite.data", "package.json"):
        (pg / name).write_text(name)
    (uml / "plantuml.js").write_text("plantuml")


@pytest.fixture
def web(tmp_path, monkeypatch):
    web = tmp_path / "web"
    web.mkdir()
    monkeypatch.setattr(studio, "WEB", web)
    monkeypatch.setattr(studio, "CACHE", tmp_path / "cache")
    for name in ("index.html", "studio.js", "style.css", "sql-worker.js",
                 "package.json", "package-lock.json"):
        (web / name).write_text(name)
    return web


def test_optional_asset_install_uses_lockfile_and_disables_scripts(web, monkeypatch):
    with pytest.raises(ValueError, match="Missing browser assets"):
        studio.assets()

    def install(command, *, cwd, check, timeout):
        assert command == ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"]
        assert cwd == studio.CACHE and check and timeout > 0
        for name in ("package.json", "package-lock.json"):
            assert (cwd / name).read_bytes() == (web / name).read_bytes()
        _browser_packages(cwd)

    monkeypatch.setattr(studio.subprocess, "run", install)
    files = studio.assets(install=True)
    assert files == studio.assets()
    assert files["/pg/pglite.wasm"].is_relative_to(studio.CACHE)
    assert "/pg/package.json" not in files
    _browser_packages(web)
    assert studio.assets()["/pg/pglite.wasm"].is_relative_to(web)


@pytest.fixture
def request_studio(web):
    _browser_packages(web)
    server, url = studio.make_server()
    address = urlsplit(url)
    assert server.server_address == ("127.0.0.1", address.port)
    assert address.fragment and address.path == "/"
    headers = {"Origin": f"http://{address.netloc}", "Content-Type": "application/json",
               "X-Studio": address.fragment}

    def request(path="/api", *, method="POST", data=b'{"action":"example"}', override=None):
        conn = HTTPConnection(address.hostname, address.port, timeout=5)
        try:
            if method == "GET":
                conn.request(method, path, headers=override or {})
            else:
                conn.request(method, path, body=data, headers={**headers, **(override or {})})
            response = conn.getresponse()
            payload = response.read()
            assert address.fragment.encode() not in payload
            return response.status, response.headers, payload
        finally:
            conn.close()

    with server:
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield request
        finally:
            server.shutdown()
            worker.join(timeout=5)


def test_browser_allowlist_and_mime_types(request_studio):
    for path, kind in {"/": "text/html", "/style.css": "text/css",
                       "/pg/pglite.wasm": "application/wasm",
                       "/pg/pglite.data": "application/octet-stream",
                       "/uml/plantuml.js": "text/javascript"}.items():
        status, headers, payload = request_studio(path, method="GET")
        assert status == 200 and headers["Content-Type"] == kind
        assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert headers["Referrer-Policy"] == "no-referrer"
        assert payload
    for path in ("/../package.json", "/pg/package.json", "/api", "/package-lock.json"):
        assert request_studio(path, method="GET")[0] == 404
    assert request_studio("/", method="GET", override={"Host": "other.invalid"})[0] == 404


def test_loopback_api_requires_origin_host_content_type_and_token(request_studio, capsys):
    for override in ({"Origin": "null"}, {"Origin": "https://other.invalid"},
                     {"Host": "other.invalid"}, {"Content-Type": "text/plain"},
                     {"X-Studio": ""}, {"X-Studio": "wrong"}):
        assert request_studio(override=override)[0] == 403
    status, headers, payload = request_studio()
    assert status == 200 and headers["Cache-Control"] == "no-store"
    assert json.loads(payload) == {"result": db_model.example(), "provider": None}
    model = db_model.example()
    request = json.dumps({"action": "build", "model": model}).encode()
    assert json.loads(request_studio(data=request)[2])["result"] == db_model.build(model)
    assert capsys.readouterr().err == ""


def test_loopback_api_rejects_bad_arguments_and_unenabled_ai(request_studio):
    for kwargs in (
        {"path": "/other"},
        {"data": b""},
        {"override": {"Content-Length": str(studio.MAX_BYTES + 1)}},
        {"data": b"[]"},
        {"data": b"{}"},
        {"data": b'{"action":"draft","problem":"shop"}'},
        {"data": b'{"action":"example","arbitrary":1}'},
        {"data": b'{"action":"example","action":"build"}'},
        {"data": b'{"action":"design"}'},
        {"data": b'{"action":"build","model":{}}'},
    ):
        status, _, body = request_studio(**kwargs)
        assert status == 400 and json.loads(body)["error"]


def test_cli_example_design_and_build(monkeypatch, capsys):
    assert studio.main(["example"]) == 0
    model = json.loads(capsys.readouterr().out)
    assert model == db_model.example()
    for command, data, expected in (
        ("design", model, db_model.design(model)),
        ("build", {"model": model}, db_model.build(model)),
    ):
        monkeypatch.setattr(studio.sys, "stdin", SimpleNamespace(buffer=BytesIO(json.dumps(data).encode())))
        assert studio.main([command]) == 0
        assert json.loads(capsys.readouterr().out) == expected


@pytest.mark.parametrize("argv,body", [
    (["draft"], b'{"problem":"shop"}'),
    (["design"], b"[]"),
    (["build"], b"{}"),
    (["build"], b" " * (studio.MAX_BYTES + 1)),
])
def test_cli_rejects_unconfigured_or_invalid_requests(argv, body, monkeypatch, capsys):
    monkeypatch.setattr(studio.sys, "stdin", SimpleNamespace(buffer=BytesIO(body)))
    with pytest.raises(SystemExit) as error:
        studio.main(argv)
    assert error.value.code == 2 and "error" in capsys.readouterr().err


def test_cli_runtime_entrypoints(monkeypatch):
    server = MagicMock()
    create = Mock(return_value=(server, "http://127.0.0.1:1/#token"))
    monkeypatch.setattr(studio, "make_server", create)
    assert studio.main(["serve", "--port", "1234", "--install-assets", "--provider", "ollama"]) == 0
    create.assert_called_once_with(1234, "ollama", True)
    server.serve_forever.assert_called_once_with()
    server.serve_forever.side_effect = KeyboardInterrupt()
    assert studio.main(["serve"]) == 130
    transport = Mock()
    monkeypatch.setattr(studio, "mcp_server", transport)
    assert studio.main(["mcp"]) == 0
    transport.assert_called_once_with(None)
    transport.return_value.run.assert_called_once_with(transport="stdio")


def test_mcp_offline_and_explicit_provider_tools(monkeypatch):
    pytest.importorskip("mcp.server.fastmcp")
    model = db_model.example()
    report = db_model.build(model)
    notes = ["Proposed rationale" for s in report["stages"] for _ in s["changes"]]
    replies = iter((model, {"notes": notes}, report["seed"]["rows"]))

    def chat(provider):
        assert provider == "ollama"
        return lambda *args, **kwargs: (json.dumps(next(replies)), None, None)

    monkeypatch.setattr(llm, "_chat_fn", chat)

    async def run():
        offline = studio.mcp_server()
        assert {t.name for t in await offline.list_tools()} == {"db_example", "db_build", "db_design"}
        enabled = studio.mcp_server("ollama")
        assert {t.name for t in await enabled.list_tools()} == {"db_" + n for n in studio.ENDPOINTS}
        for server, tool, arguments, expected in (
            (offline, "db_example", {}, model),
            (offline, "db_design", {"model": model, "source": report["domain_puml"]},
             db_model.design(model)),
            (offline, "db_build", {"model": model, "rows": report["seed"]["rows"]}, report),
            (enabled, "db_draft", {"problem": model["problem"]}, db_model.design(model)),
            (enabled, "db_explain", {"model": model}, {"notes": notes}),
            (enabled, "db_synthesize", {"model": model}, report["seed"]),
        ):
            result = await server.call_tool(tool, arguments)
            assert json.loads(result[0].text) == expected

    asyncio.run(run())


def test_cli_accepts_a_saved_design_or_report_and_discards_imported_sql(monkeypatch, capsys):
    draft = db_model.design(db_model.example())
    report = db_model.build(draft["model"])
    notes = ["Comment" for stage in report["stages"] for _ in stage["changes"]]
    reviewed = db_model.build(draft["model"], notes=notes)
    for data, expected in ((draft, report), (report, report), (reviewed, reviewed)):
        saved = {**data, "initial": {"ddl": "select 123"}}
        monkeypatch.setattr(studio.sys, "stdin", SimpleNamespace(buffer=BytesIO(json.dumps(saved).encode())))
        assert studio.main(["build"]) == 0
        assert json.loads(capsys.readouterr().out) == expected
    data = {**draft, "seed": {}}
    monkeypatch.setattr(studio.sys, "stdin", SimpleNamespace(buffer=BytesIO(json.dumps(data).encode())))
    with pytest.raises(SystemExit):
        studio.main(["build"])
