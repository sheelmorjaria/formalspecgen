# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Hash-pinned PlantUML inside the existing strict Linux execution boundary."""
import os
import json
from pathlib import Path
import re
import shutil
import stat
import tempfile
import xml.etree.ElementTree as ET

from pipeline.execution import ExecutionPolicy, ExecutionRequest, SourceSnapshot, StrictSandboxExecutor
from pipeline.generation_workflows import sha256

PLANTUML_VERSION = "1.2026.10"
PLANTUML_SHA256 = "e9bc9e6b2eb715e8c0c929f3dcb5fc1923be13f37599b09c293c66d354e88686"
MAX_SVG_BYTES = 1_000_000


class RenderingFailure(ValueError):
    def __init__(self, message, observation):
        super().__init__(message)
        self.observation = observation


def safe_svg(content):
    """Emit passive SVG only; reject active content, external links and XML entities."""
    if len(content.encode()) > MAX_SVG_BYTES or any(token in content.upper() for token in ("<!DOCTYPE", "<!ENTITY")):
        raise ValueError("unsafe or excessive SVG")
    root = ET.fromstring(content)
    namespace = "{http://www.w3.org/2000/svg}"
    allowed = {"svg", "g", "rect", "path", "text", "tspan", "line", "polyline", "polygon", "circle", "ellipse",
               "defs", "marker", "style", "linearGradient", "stop", "title", "desc", "clipPath"}
    if root.tag != namespace + "svg":
        raise ValueError("renderer did not return an SVG document")
    for dimension in ("width", "height"):
        size = root.attrib.get(dimension, "")
        if not re.fullmatch(r"\d+(?:\.\d+)?(?:px)?", size) or not 0 < float(size.removesuffix("px")) <= 8192:
            raise ValueError("SVG dimensions exceed the rendering limit")
    count = 0
    for element in root.iter():
        count += 1
        if count > 50_000 or element.tag not in {namespace + tag for tag in allowed}:
            raise ValueError("SVG contains unsupported elements")
        for key, value in element.attrib.items():
            local = key.rsplit("}", 1)[-1].lower()
            if local.startswith("on") or local in {"href", "src", "base"} or "\\" in value or "@" in value:
                raise ValueError("SVG contains active or linked content")
            for target in re.findall(r"url\((.*?)\)", value, re.I):
                if not re.fullmatch(r"#[A-Za-z0-9_-]+", target):
                    raise ValueError("SVG contains an external resource")
        if element.tag == namespace + "style" and (element.text or "").strip():
            raise ValueError("SVG cannot contain stylesheets")
    # Re-serialization drops processing instructions and comments, including source metadata.
    return ET.tostring(root, encoding="unicode")


def render(puml, captured_input, context, *, executor=None):
    context.require("external_execution")
    jar = Path(os.environ.get("FORMALSPECGEN_PLANTUML_JAR", "tools/plantuml.jar"))
    fd = os.open(jar, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("PlantUML must be a regular operator-configured jar")
        binary = stream.read(32_000_001)
    if len(binary) > 32_000_000 or sha256(binary) != PLANTUML_SHA256:
        raise ValueError("PlantUML jar identity differs from the pinned renderer")
    java = shutil.which("java")
    if java is None:
        raise ValueError("Java is unavailable for local SVG rendering")
    java = Path(java).resolve()
    from pipeline.isolated_verification import _java_configuration_paths
    readonly = (java.parent.parent, *_java_configuration_paths(str(java.parent.parent)))
    if Path("/etc/fonts").is_dir():
        readonly += (Path("/etc/fonts"),)
    policy = ExecutionPolicy(timeout_s=60, max_memory_bytes=1024**3, max_processes=128,
                             max_output_bytes=MAX_SVG_BYTES, max_file_bytes=8 * 1024**2)
    with tempfile.TemporaryDirectory(prefix="formalspecgen-diagram-") as folder:
        root = Path(folder)
        snapshot = SourceSnapshot.create(root / "input", {"diagram.puml": puml,
            "renderer.jar": binary, "model.json": captured_input})
        workspace = root / "work"
        workspace.mkdir()
        command = ("/bin/sh", "-eu", "-c", 'exec "$@" < /input/diagram.puml', "formalspecgen-diagram",
                   str(java), "-Xmx512m", "-XX:ActiveProcessorCount=2", "-Djava.awt.headless=true",
                   "-DPLANTUML_SECURITY_PROFILE=SANDBOX", "-jar", "/input/renderer.jar",
                   "-tsvg", "-failfast2", "-nometadata", "-charset", "UTF-8", "-pipe")
        observation = (executor or StrictSandboxExecutor()).execute(ExecutionRequest(
            tool="plantuml-svg", command=command, snapshot=snapshot, workspace=workspace,
            policy=policy, readonly_paths=readonly))
    if (observation.status != "COMPLETED" or observation.exit_code != 0
            or observation.policy_compliance != "ENFORCED" or observation.timed_out or observation.output_truncated):
        raise RenderingFailure("isolated SVG rendering did not complete with enforced policy: " + observation.status, observation.as_dict())
    try:
        svg = safe_svg(observation.output)
        aliases = re.findall(r" as (n_[a-f0-9]{64})(?: \{)?$", puml, re.M)
        if re.search(r'^\(\*\) --> "', puml, re.M):
            labels = re.findall(r'("(?:[^"\\]|\\.)*") as n_[a-f0-9]{64}', puml)
            text = "".join(ET.fromstring(svg).itertext())
            if not labels or any(json.loads(label) not in text for label in labels):
                raise ValueError("SVG is missing generated activity labels")
        elif any(identifier not in svg for identifier in aliases):
            raise ValueError("SVG is missing generated node identities")
        return svg, observation.as_dict()
    except (ValueError, ET.ParseError) as exc:
        raise RenderingFailure(str(exc), observation.as_dict()) from exc
