# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Local Design Studio previews. No provider, filesystem export or approval authority."""
import argparse
import subprocess
from pathlib import Path

from . import config, db_model, db_studio
from .diagramming.plantuml import generate
from .diagramming.render import safe_svg
from .diagramming.views import extract, trace
from .generation_workflows import sha256

WEB = Path(__file__).with_name("design_web")


def example(view="class"):
    if view == "state":
        return config.resource_path("domains", "v2", "inventory.json").read_text()
    if view in {"usecase", "activity", "sequence"}:
        from .requirements.example import example as catalogue_example
        return catalogue_example().model_dump_json(indent=2)
    if view not in {"class", "erd"}:
        raise ValueError("unsupported diagram view")
    import json
    return json.dumps(db_model.example(), indent=2)


def preview(source_text, view, use_case=None):
    if not isinstance(source_text, str) or view not in {"class", "erd", "state", "usecase", "activity", "sequence"}:
        raise ValueError("expected bounded JSON source and a supported view")
    document = db_model.decode(source_text)
    graph, associations = extract(document, view, sha256(source_text.encode()), use_case=use_case)
    return {"diagram": graph.model_dump(mode="json"), "plantuml": generate(graph),
            "requirement_associations": associations, "claim": "NO_PROOF",
            "preview_only": True, "durable_publication": False}


def trace_element(source_text, view, element, use_case=None):
    data = preview(source_text, view, use_case)
    from .diagramming.models import Diagram
    return trace(Diagram.model_validate(data["diagram"]), element, db_model.decode(source_text))


def make_server(port=0, install=False):
    files = db_studio.assets(install)
    files["/database"] = files["/"]
    files["/"] = WEB / "index.html"
    files.update({"/design.js": WEB / "design.js", "/design.css": WEB / "design.css"})
    actions = {**db_model.operations(), "diagram_example": example, "diagram_preview": preview,
               "diagram_trace": trace_element, "diagram_svg": safe_svg}
    return db_studio.make_server(port, asset_files=files, action_table=actions)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="formalspecgen-design", description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    serve = sub.add_parser("serve", help="open local class, ER and sequential state previews")
    serve.add_argument("--port", type=int, default=0)
    serve.add_argument("--install-assets", action="store_true")
    args = parser.parse_args(argv)
    try:
        server, url = make_server(args.port, args.install_assets)
        with server:
            print(f"Open {url} in a local browser. Ctrl+C stops Design Studio.", flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        return 130
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
