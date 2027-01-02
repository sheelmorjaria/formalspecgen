# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Restore private operator engine bytes without logging or caching their contents."""

import base64
import gzip
import io
import os
from pathlib import Path

from pipeline.generation_workflows import sha256
from pipeline.pari_scope.execution import ENGINE_SHA256

PARTS = 17


def restore(root, parts):
    if len(parts) != PARTS or any(not p or len(p) > 32000 for p in parts):
        raise ValueError("private engine parts missing or oversized")
    try:
        compressed = base64.b64decode("".join(parts), validate=True)
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as handle:
            content = handle.read(2000001)
    except (OSError, ValueError, EOFError) as exc:
        raise ValueError("invalid private engine encoding") from exc
    if len(content) > 2000000 or sha256(content) != ENGINE_SHA256:
        raise ValueError("private engine identity mismatch")
    root = Path(root)
    root.mkdir(mode=0o700, parents=False, exist_ok=False)
    target = root / "pari.js"
    with target.open("xb") as handle:
        os.chmod(target, 0o600)
        handle.write(content)
    return target


def main():
    # RUNNER_TEMP is a trusted runner location, never a model-supplied destination.
    root = Path(os.environ["RUNNER_TEMP"]) / "pari-private-operator"
    target = restore(
        root,
        [os.environ.get(f"FSG_PARI_PART_{i:02d}", "") for i in range(1, PARTS + 1)],
    )
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as handle:
        handle.write(f"FORMALSPECGEN_PARI_ENGINE={target}\n")


if __name__ == "__main__":
    main()
