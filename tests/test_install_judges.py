"""Installation integrity tests use tiny local archives; no network or judges."""
import io
import json
from pathlib import Path
import stat
import tarfile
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
    assert lock["profiles"]["java"] == ["openjml"]
    assert lock["profiles"]["architecture"] == ["tlc"]
    assert lock["profiles"]["rust-bundles"] == ["prusti", "kani"]
    assert lock["profiles"]["c-cpp"] == ["frama-c", "esbmc"]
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
    assert 'ENTRYPOINT ["/opt/formalspecgen/source/docker/entrypoint.sh"]' in dockerfile.split("FROM base AS", 1)[0]


def tar_archive(tmp_path, members, prefix=b""):
    content = io.BytesIO()
    with tarfile.open(fileobj=content, mode="w:gz") as bundle:
        for name, kind, link in members:
            item = tarfile.TarInfo(name)
            item.type = kind
            item.mode = 0o755
            item.linkname = link
            if kind == tarfile.REGTYPE:
                item.size = 5
                bundle.addfile(item, io.BytesIO(b"judge"))
            else:
                bundle.addfile(item)
    path = tmp_path / "fixture.tar.gz"
    path.write_bytes(prefix + content.getvalue())
    return path


def test_tar_embedded_payload_and_self_hardlink_do_not_execute_preamble(tmp_path):
    preamble = b"#!/bin/sh\nexit 99 # must never execute\n"
    archive = tar_archive(tmp_path, [("./", tarfile.DIRTYPE, ""),
                                   ("./bin/judge", tarfile.REGTYPE, ""),
                                   ("./bin/judge", tarfile.LNKTYPE, "./bin/judge")], preamble)
    target = tmp_path / "out"
    installer.extract_tar(archive, target, 1000, len(preamble))
    assert (target / "bin/judge").read_bytes() == b"judge"
    assert (target / "bin/judge").stat().st_mode & 0o111


@pytest.mark.parametrize("members", [
    [("../escape", tarfile.REGTYPE, "")],
    [("/escape", tarfile.REGTYPE, "")],
    [("escape", tarfile.SYMTYPE, "../escape")],
    [("escape", tarfile.LNKTYPE, "other")],
    [("escape", tarfile.LNKTYPE, "escape")],
    [("fifo", tarfile.FIFOTYPE, "")],
    [("a", tarfile.REGTYPE, ""), ("a", tarfile.REGTYPE, "")],
])
def test_tar_rejects_unsafe_members(tmp_path, members):
    archive = tar_archive(tmp_path, members)
    with pytest.raises(ValueError):
        installer.extract_tar(archive, tmp_path / "out", 1000)
    assert not (tmp_path / "escape").exists()


def test_tar_expansion_limit_and_installation(tmp_path):
    archive = tar_archive(tmp_path, [("bin/judge", tarfile.REGTYPE, "")])
    with pytest.raises(ValueError, match="expansion"):
        installer.extract_tar(archive, tmp_path / "out", 1)
    f = fixture_archive(tmp_path)
    f.spec.update(format="tar.gz", sha256=installer.digest(archive))
    (f.cache / f.spec["sha256"]).write_bytes(archive.read_bytes())
    install(f)
    assert (f.prefix / "judge/bin/judge").read_bytes() == b"judge"
    assert install(f)["version"] == "test"


@pytest.mark.parametrize("offset", [-1, 1.5, True, 9999999999])
def test_lock_rejects_invalid_embedded_payload_offsets(tmp_path, offset):
    lock = json.loads(installer.DEFAULT_LOCK.read_text())
    lock["judges"]["frama-c"]["payload_offset"] = offset
    path = tmp_path / "lock.json"
    path.write_text(json.dumps(lock))
    with pytest.raises(ValueError, match="payload offset"):
        installer.load_lock(path)


def test_local_archive_seed_keeps_hash_and_corrupt_cache_rejection(tmp_path):
    f = fixture_archive(tmp_path)
    destination = f.cache / f.spec["sha256"]
    destination.unlink()
    installer.seed_archive(f.spec, f.archive, f.cache)
    assert destination.read_bytes() == f.archive.read_bytes()
    installer.seed_archive(f.spec, f.archive, f.cache)
    destination.write_bytes(b"corrupt cache")
    with pytest.raises(ValueError, match="cached judge digest"):
        installer.seed_archive(f.spec, f.archive, f.cache)
    assert destination.read_bytes() == b"corrupt cache"


def test_local_archive_seed_rejects_wrong_bytes_and_limit(tmp_path):
    f = fixture_archive(tmp_path)
    wrong = tmp_path / "wrong"
    wrong.write_bytes(b"wrong archive")
    with pytest.raises(ValueError, match="digest mismatch"):
        installer.seed_archive(f.spec, wrong, f.cache)
    f.spec["max_download_bytes"] = 1
    with pytest.raises(ValueError, match="limit"):
        installer.seed_archive(f.spec, f.archive, f.cache)
    with pytest.raises(ValueError, match="regular file"):
        installer.seed_archive(f.spec, tmp_path, f.cache)
    assert not list(f.cache.glob("import-*"))


@pytest.mark.parametrize("argument", ["judge=http://mirror.invalid/a", "unknown=https://mirror.invalid/a", "no-equals"])
def test_invalid_mirror_cannot_change_installation(tmp_path, argument):
    f = fixture_archive(tmp_path)
    lock = {"schema_version": 1, "platform": "linux-x86_64", "profiles": {"fixture": ["judge"]}, "judges": {"judge": f.spec}}
    path = tmp_path / "lock.json"
    path.write_text(json.dumps(lock))
    with pytest.raises(SystemExit) as error:
        installer.main(["--lock", str(path), "--profile", "fixture", "--prefix", str(f.prefix),
                        "--cache", str(f.cache), "--archive-url", argument])
    assert error.value.code == 1
    assert not f.prefix.exists()


def test_operator_mirror_and_local_import_keep_the_locked_digest(tmp_path, monkeypatch):
    f = fixture_archive(tmp_path)
    (f.cache / f.spec["sha256"]).unlink()
    lock = {"schema_version": 1, "platform": "linux-x86_64", "profiles": {"fixture": ["judge"]}, "judges": {"judge": f.spec}}
    path = tmp_path / "lock.json"
    path.write_text(json.dumps(lock))
    monkeypatch.setattr(installer, "urlopen", lambda *a, **kw: pytest.fail("offline network access"))
    installer.main(["--lock", str(path), "--profile", "fixture", "--prefix", str(f.prefix),
                    "--cache", str(f.cache), "--archive-url", "judge=https://mirror.invalid/a",
                    "--archive", "judge=" + str(f.archive), "--offline"])
    receipt = json.loads((f.prefix / ".judge-installation.json").read_text())
    assert receipt["archive_sha256"] == f.spec["sha256"]
    assert path.read_text() == json.dumps(lock)


def test_preserved_prusti_mirror_and_docker_use_the_same_locked_identity():
    import yaml
    lock = installer.load_lock(installer.DEFAULT_LOCK.with_name("judges.baseline.lock.json"))
    spec = lock["judges"]["prusti"]
    assert "/formalspecgen-judge-artifacts/releases/download/prusti-2024-03-26-1504/" in spec["url"]
    assert spec["sha256"] == "1f504aa6b26169e8438c9e98624f800c20a6193a997df19768b28d8173b35057"
    root = installer.DEFAULT_LOCK.parents[1]
    dockerfile = (root / "Dockerfile").read_text()
    assert 'if [ -n "$PRUSTI_ARCHIVE_URL" ]' in dockerfile
    assert '--archive-url "prusti=$PRUSTI_ARCHIVE_URL"' in dockerfile
    compose = yaml.safe_load((root / "compose.yaml").read_text())
    assert compose["services"]["rust-bundles"]["build"]["args"]["PRUSTI_ARCHIVE_URL"] == "${FSG_PRUSTI_ARCHIVE_URL:-}"
    current = installer.load_lock(installer.DEFAULT_LOCK)["judges"]["prusti"]
    experiment = installer.load_lock(installer.DEFAULT_LOCK.with_name("judges.prusti-0.3.lock.json"))["judges"]["prusti"]
    assert current["sha256"] == spec["sha256"]
    assert experiment["sha256"] == "a76ae301b8184cfaf01e76f36cca858fc45bffa97f7eb22da84061242c104af4"
    assert experiment["rust_toolchain"] == "nightly-2026-08-15"


def test_real_installer_keeps_a_committed_checkout_clean(tmp_path):
    import subprocess
    checkout = tmp_path / 'checkout'
    subprocess.run(['git', 'init', '--quiet', str(checkout)], check=True)
    (checkout / 'tracked.txt').write_text('committed source\n')
    subprocess.run(['git', '-C', str(checkout), 'add', 'tracked.txt'], check=True)
    subprocess.run(['git', '-C', str(checkout), '-c', 'user.name=Fixture',
                    '-c', 'user.email=fixture@example.invalid', '-c', 'commit.gpgsign=false',
                    '-c', 'core.hooksPath=/dev/null', 'commit', '--quiet', '-m', 'fixture'], check=True)
    fixture = fixture_archive(tmp_path)
    before = subprocess.check_output(['git', '-C', str(checkout), 'status', '--porcelain'])
    install(fixture)
    install(fixture)  # Cache-hit verification also leaves source untouched.
    assert not fixture.prefix.is_relative_to(checkout)
    assert (fixture.prefix / '.judge-installation.json').is_file()
    assert subprocess.check_output(['git', '-C', str(checkout), 'status', '--porcelain']) == before == b''


@pytest.mark.parametrize("filename", ["judges.lock.json", "judges.prusti-0.3.lock.json"])
def test_tlc_preserves_qualified_bytes_using_immutable_mirror(filename):
    lock = installer.load_lock(installer.DEFAULT_LOCK.with_name(filename))
    tlc = lock["judges"]["tlc"]
    assert tlc["sha256"] == "660e7b331afbf57249801377f8352d12d953c838bf94e1dedd6b4c42bc6766c8"
    assert tlc["url"] == (
        "https://github.com/sheelmorjaria/formalspecgen-judge-artifacts/"
        "releases/download/tlc-52a6ba2d8259/tla2tools-52a6ba2d8259.jar")
    assert tlc["source_revision"] == "52a6ba2d8259ab43c365cc525d4f36e4da2986c9"
    assert tlc["upstream_url"] == "https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar"
