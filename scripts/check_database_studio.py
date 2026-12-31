# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Optional browser acceptance check. Uses real local PlantUML and PGlite."""
from __future__ import annotations

import json
import hashlib
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from playwright.sync_api import sync_playwright

from pipeline.db_studio import make_server


def exercise(page, url, temp):
    errors = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.on("dialog", lambda dialog: dialog.accept())
    page.add_init_script("window.print = () => { window.printReady = true }")
    page.goto(url)
    page.set_default_timeout(30000)

    def ready():
        page.locator("#studio:not([inert])").wait_for()
        assert page.locator("#alert").is_hidden(), page.locator("#alert").inner_text()

    def click(action):
        page.locator(f'button[data-act="{action}"]').click()
        ready()

    def query(statement):
        page.locator("#query").fill(statement)
        click("run")
        page.locator("#run:enabled").wait_for()
        return page.locator("#results").inner_text().strip()

    ready()
    click("new")
    assert page.locator("#title").input_value() == "Untitled project"
    click("sample")
    click("next")
    source = page.locator("#source")
    source.fill(source.input_value().replace("city : text", "city : text\n  postcode : text?"))
    click("update")
    assert "postcode" in source.input_value()
    click("next")
    assert page.locator("#diagram img").is_visible()
    click("next")
    assert '"postcode" text' in page.locator("pre").inner_text()
    click("next")
    for i, count in enumerate((3, 5, 6)):
        click(f"form{i}")
        assert page.locator("#diagram img").is_visible()
        assert page.locator("pre").inner_text().count("CREATE TABLE") == count

    click("next")
    page.locator("#run:enabled").wait_for()
    count_query = "SELECT count(*) FROM order_line"
    assert query(count_query).endswith("4")
    assert query("SELECT * FROM no_such_table") == ""
    assert "does not exist" in page.locator("#query-status").inner_text()
    assert query("DELETE FROM order_line; " + count_query).endswith("0")
    click("reset")
    page.locator("#run:enabled").wait_for()
    assert query(count_query).endswith("4")

    click("next")
    with page.expect_download() as download:
        click("export")
    path = temp / "project.json"
    download.value.save_as(path)
    report = json.loads(path.read_text())
    assert "postcode" in report["initial"]["ddl"]
    report["initial"]["ddl"] = "invalid"
    path.write_text(json.dumps(report))
    page.locator("#file").set_input_files(path)
    page.locator("#problem").wait_for()
    ready()
    click("go3")
    assert "postcode" in page.locator("pre").inner_text()
    click("go6")
    click("pdf")
    assert page.evaluate("window.printReady")
    assert page.pdf(prefer_css_page_size=True, print_background=True).startswith(b"%PDF")
    assert not errors, errors


def exercise_constraint_tests(page):
    """Observe generated SQLSTATE expectations in PGlite, isolated per case."""
    from pipeline import db_model
    from pipeline.database_test_generation import generate_constraint_tests
    plan = generate_constraint_tests(db_model.build(db_model.example()), [])
    observed = page.evaluate("""async plan => {
        const {PGlite} = await import('/pg/index.js');
        const db = await PGlite.create();
        const observed = [];
        let version;
        try {
            version = (await db.query('SELECT version() AS version')).rows[0].version;
            for (const test of plan.cases) {
                await db.exec('BEGIN');
                try {
                    await db.exec(plan.setup_sql);
                    let code = '00000';
                    try { await db.exec(test.sql); } catch (error) { code = error.code; }
                    observed.push({id: test.id, code});
                } finally { await db.exec('ROLLBACK'); }
            }
        } finally { await db.close(); }
        return {cases: observed, version};
    }""", plan)
    assert observed["cases"] == [{"id": c["id"], "code": c["expected_sqlstate"]} for c in plan["cases"]], observed
    print(f"Database constraint expectations checked: {len(observed['cases'])}")
    return {"plan": plan, "observed": observed}


if __name__ == "__main__":
    server, url = make_server()
    with server, TemporaryDirectory() as folder, sync_playwright() as playwright:
        Thread(target=server.serve_forever, daemon=True).start()
        browser = playwright.chromium.launch(executable_path=os.getenv("CHROMIUM_BIN"))
        try:
            page = browser.new_page()
            exercise(page, url, Path(folder))
            observation = exercise_constraint_tests(page)
            if os.getenv("FORMALSPECGEN_DB_BROWSER_REPORT"):
                root = Path(__file__).resolve().parents[1]
                def git(*args):
                    return subprocess.check_output(["git", *args], cwd=root, text=True).strip()
                files = [*root.glob("pipeline/db_*.py"), *root.glob("pipeline/database_*.py"),
                         *root.glob("pipeline/db_web/*.*"), Path(__file__)]
                report = {"schema": "formalspecgen-database-browser-acceptance-v1",
                          "revision": git("rev-parse", "HEAD"), "tree": git("rev-parse", "HEAD^{tree}"),
                          "working_tree_clean": not bool(git("status", "--porcelain")),
                          "claim": "NO_PROOF", "scope": "local-browser-and-pglite-fixtures-only",
                          "browser_checks_passed": True, **observation,
                          "source_sha256": {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
                                            for p in sorted(files)}}
                Path(os.environ["FORMALSPECGEN_DB_BROWSER_REPORT"]).write_text(json.dumps(report, indent=2) + "\n")
            print("Database Studio browser checks passed")
        finally:
            browser.close()
            server.shutdown()
