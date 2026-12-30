"""Installation integrity tests use tiny local archives; no network or judges."""
import io
import json
from pathlib import Path
import stat
from types import SimpleNamespace
import zipfile

import pytest

from scripts import install_judges as installer


def fixture_archive(tmp_path, files=None):
    archive = tmp_path / "fixture.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        for name, content in (files or {"bin/judge": b"judge bytes"}).items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFREG | 0o755) << 16
            bundle.writestr(info, content)
    spec = {"version": "test", "url": "https://example.invalid/judge.zip",
            "sha256": installer.digest(archive), "format": "zip", "destination": "judge",
            "required_files": ["bin/judge"], "max_download_bytes": 10000,
            "max_expanded_bytes": 10000}
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / spec["sha256"]).write_bytes(archive.read_bytes())
    return SimpleNamespace(spec=spec, cache=cache, prefix=tmp_path / "tools", archive=archive)


def install(f):
    return installer.install("judge", f.spec, f.prefix, f.cache, True, "lock identity")


def test_offline_install_is_idempotent_and_preserves_executable_mode(tmp_path, monkeypatch):
    f = fixture_archive(tmp_path)
    monkeypatch.setattr(installer, "urlopen", lambda *a, **kw: pytest.fail("offline network access"))
    receipt = install(f)
    assert (f.prefix / "judge/bin/judge").read_bytes() == b"judge bytes"
    assert (f.prefix / "judge/bin/judge").stat().st_mode & 0o111
    assert install(f) == receipt
    assert json.loads((f.prefix / ".judge-installation.json").read_text()) == receipt


@pytest.mark.parametrize("mutation", ["content", "mode", "extra", "missing", "symlink"])
def test_existing_installation_tampering_is_rejected(tmp_path, mutation):
    f = fixture_archive(tmp_path)
    install(f)
    target = f.prefix / "judge/bin/judge"
    if mutation == "content":
        target.write_bytes(b"tampered")
    elif mutation == "mode":
        target.chmod(0o644)
    elif mutation == "extra":
        (f.prefix / "judge/extra").write_text("extra")
    else:
        target.unlink()
        if mutation == "symlink":
            target.symlink_to(f.archive)
    with pytest.raises(ValueError):
        install(f)


def test_corrupt_cache_fails_even_with_existing_install(tmp_path):
    f = fixture_archive(tmp_path)
    install(f)
    (f.cache / f.spec["sha256"]).write_bytes(b"corrupt")
    with pytest.raises(ValueError, match="cached judge digest"):
        install(f)


def test_missing_offline_archive_does_not_publish(tmp_path):
    f = fixture_archive(tmp_path)
    (f.cache / f.spec["sha256"]).unlink()
    with pytest.raises(ValueError, match="offline"):
        install(f)
    assert not f.prefix.exists()


@pytest.mark.parametrize("path", ["../escape", "/absolute", "bin/../../escape", "C:/escape", "bin\\escape"])
def test_archive_traversal_never_publishes(tmp_path, path):
    f = fixture_archive(tmp_path, {path: b"unsafe"})
    with pytest.raises(ValueError, match="unsafe"):
        install(f)
    assert not (f.prefix / "judge").exists()
    assert not (tmp_path / "escape").exists()


def test_expansion_limit_and_required_files_are_enforced(tmp_path):
    f = fixture_archive(tmp_path)
    f.spec["max_expanded_bytes"] = 1
    with pytest.raises(ValueError, match="expansion"):
        install(f)
    f.spec["max_expanded_bytes"] = 10000
    f.spec["required_files"] = ["absent"]
    with pytest.raises(ValueError, match="required"):
        install(f)
    assert not (f.prefix / "judge").exists()


@pytest.mark.parametrize("kind", ["symlink", "duplicate"])
def test_special_and_duplicate_archive_entries_rejected(tmp_path, kind):
    path = tmp_path / "unsafe.zip"
    with zipfile.ZipFile(path, "w") as bundle:
        item = zipfile.ZipInfo("entry")
        item.external_attr = ((stat.S_IFLNK if kind == "symlink" else stat.S_IFREG) | 0o777) << 16
        bundle.writestr(item, b"target")
        if kind == "duplicate":
            with pytest.warns(UserWarning):
                bundle.writestr(item, b"another")
    with pytest.raises(ValueError, match="special"):
        installer.extract_zip(path, tmp_path / "out", 10000)


def test_plain_file_install_and_changed_lock_rejection(tmp_path):
    f = fixture_archive(tmp_path)
    f.spec.update(format="file", destination="judge.jar", required_files=[])
    install(f)
    assert (f.prefix / "judge.jar").read_bytes() == f.archive.read_bytes()
    with pytest.raises(ValueError, match="differs"):
        installer.install("judge", f.spec, f.prefix, f.cache, True, "other lock")


def test_download_hash_limit_and_https_redirect(monkeypatch, tmp_path):
    f = fixture_archive(tmp_path)
    (f.cache / f.spec["sha256"]).unlink()
    class Response(io.BytesIO):
        url = "https://example.invalid/archive"
        def geturl(self):
            return self.url
    monkeypatch.setattr(installer, "urlopen", lambda *a, **kw: Response(b"wrong"))
    with pytest.raises(ValueError, match="downloaded judge digest"):
        installer.fetch(f.spec, f.cache, False)
    Response.url = "http://example.invalid/archive"
    with pytest.raises(ValueError, match="HTTPS"):
        installer.fetch(f.spec, f.cache, False)
    Response.url = "https://example.invalid/archive"
    f.spec["max_download_bytes"] = 1
    with pytest.raises(ValueError, match="limit"):
        installer.fetch(f.spec, f.cache, False)
    assert not list(f.cache.iterdir())
    f.spec["max_download_bytes"] = 10000
    monkeypatch.setattr(installer, "urlopen", lambda *a, **kw: Response(f.archive.read_bytes()))
    assert installer.fetch(f.spec, f.cache, False).read_bytes() == f.archive.read_bytes()


def test_repository_lock_and_cli_fail_closed(tmp_path, monkeypatch):
    lock = installer.load_lock(installer.DEFAULT_LOCK)
    assert lock["profiles"] == {"java": ["openjml"], "architecture": ["tlc"]}
    args = ["--profile", "unknown", "--prefix", str(tmp_path / "tools"), "--cache", str(tmp_path / "cache")]
    with pytest.raises(SystemExit) as error:
        installer.main(args)
    assert error.value.code == 1
    monkeypatch.setattr(installer.platform, "system", lambda: "Other")
    with pytest.raises(SystemExit) as error:
        installer.main(args)
    assert error.value.code == 1


def test_container_configuration_keeps_qualification_boundary():
    import yaml
    root = Path(__file__).resolve().parents[1]
    compose = yaml.safe_load((root / "compose.yaml").read_text())
    for service in compose["services"].values():
        assert service["read_only"] and service["network_mode"] == "none"
        assert service["cap_drop"] == ["ALL"]
        assert not service.get("privileged")
        assert service["mem_limit"] and service["pids_limit"]
    dockerfile = (root / "Dockerfile").read_text()
    assert "FORMALSPECGEN_REQUIRE_QUALIFIED_CLAIM_CORE=1" in dockerfile
    assert "--require-hashes" in dockerfile
    assert "USER fsg" in dockerfile and "--snapshot" in dockerfile
