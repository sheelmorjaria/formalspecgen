"""Private engine restoration validates before writing, with bounded decompression."""

import base64
import gzip

import pytest
from pipeline.generation_workflows import sha256
from scripts import restore_pari_ci_asset as module


def parts(content):
    encoded = base64.b64encode(gzip.compress(content, mtime=0)).decode()
    # Small fixture with the same fixed part count, never actual engine source.
    width = len(encoded) // module.PARTS
    return [encoded[i * width : (i + 1) * width] for i in range(module.PARTS - 1)] + [
        encoded[(module.PARTS - 1) * width :]
    ]


def test_restore_exact_private_bytes(tmp_path, monkeypatch):
    content = b"operator fixture engine" * 20
    monkeypatch.setattr(module, "ENGINE_SHA256", sha256(content))
    path = module.restore(tmp_path / "private", parts(content))
    assert path.read_bytes() == content
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    with pytest.raises(FileExistsError):
        module.restore(path.parent, parts(content))


@pytest.mark.parametrize(
    "values",
    [
        [],
        [""] * module.PARTS,
        ["A" * 32001] * module.PARTS,
        ["not base64!"] * module.PARTS,
        ["YWJj"] * module.PARTS,
    ],
)
def test_missing_or_malformed_parts(tmp_path, values):
    with pytest.raises(ValueError):
        module.restore(tmp_path / "private", values)
    assert not (tmp_path / "private").exists()


@pytest.mark.parametrize("content", [b"wrong bytes" * 20, b"A" * 2000001])
def test_digest_and_decompression_limits(tmp_path, content):
    with pytest.raises(ValueError, match="identity"):
        module.restore(tmp_path / "private", parts(content))
    assert not (tmp_path / "private").exists()
