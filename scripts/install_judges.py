#!/usr/bin/env python3
"""Install locked release bytes, without root, shell execution or policy changes.

The prefix and cache must be operator-controlled. An installation receipt records
download identity; it is not a verification or environment-qualification receipt.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import shutil
import stat
import tarfile
import tempfile
from urllib.parse import urlparse
from urllib.request import urlopen
import zipfile


DEFAULT_LOCK = Path(__file__).resolve().parents[1] / "environments/judges.lock.json"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest() if hasattr(hashlib, "file_digest") else _hash(stream)


def _hash(stream):
    value = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        value.update(chunk)
    return value.hexdigest()


def load_lock(path):
    data = json.loads(path.read_text())
    if data.get("schema_version") != 1 or data.get("platform") != "linux-x86_64":
        raise ValueError("unsupported judge lock schema or platform")
    for name, spec in data["judges"].items():
        if len(spec["sha256"]) != 64 or any(c not in "0123456789abcdef" for c in spec["sha256"]):
            raise ValueError(f"invalid SHA-256 for {name}")
        if urlparse(spec["url"]).scheme != "https":
            raise ValueError("judge downloads require HTTPS")
        safe_path(spec["destination"])
        if spec["format"] not in {"file", "zip", "tar.gz"}:
            raise ValueError("unsupported archive format")
        offset = spec.get("payload_offset", 0)
        if type(offset) is not int or offset < 0 or offset > spec["max_download_bytes"]:
            raise ValueError("invalid archive payload offset")
        for item in spec["required_files"]:
            safe_path(item)
    return data


def safe_path(name):
    path = PurePosixPath(name)
    if not name or "\\" in name or path.is_absolute() or ".." in path.parts or ":" in name or path == PurePosixPath("."):
        raise ValueError(f"unsafe installation path: {name!r}")
    return path


def fetch(spec, cache, offline):
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / spec["sha256"]
    if archive.exists():
        if archive.stat().st_size > spec["max_download_bytes"] or digest(archive) != spec["sha256"]:
            raise ValueError("cached judge digest mismatch; remove the corrupt cache entry explicitly")
        return archive
    if offline:
        raise ValueError("offline judge archive is absent from cache")
    fd, temporary = tempfile.mkstemp(prefix="download-", dir=cache)
    try:
        with os.fdopen(fd, "wb") as output, urlopen(spec["url"], timeout=60) as response:
            if urlparse(response.geturl()).scheme != "https":
                raise ValueError("download redirected away from HTTPS")
            total = 0
            while chunk := response.read(1024 * 1024):
                total += len(chunk)
                if total > spec["max_download_bytes"]:
                    raise ValueError("judge download exceeds configured limit")
                output.write(chunk)
        if digest(Path(temporary)) != spec["sha256"]:
            raise ValueError("downloaded judge digest mismatch")
        os.replace(temporary, archive)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return archive


def seed_archive(spec, source, cache):
    """Import operator-supplied bytes, preserving the exact locked digest."""
    cache.mkdir(parents=True, exist_ok=True)
    if not source.is_file():
        raise ValueError("supplied judge archive must be a regular file")
    if source.stat().st_size > spec["max_download_bytes"]:
        raise ValueError("supplied judge archive exceeds configured limit")
    fd, temporary = tempfile.mkstemp(prefix="import-", dir=cache)
    try:
        with os.fdopen(fd, "wb") as output, source.open("rb") as stream:
            total = 0
            while chunk := stream.read(1024 * 1024):
                total += len(chunk)
                if total > spec["max_download_bytes"]:
                    raise ValueError("supplied judge archive exceeds configured limit")
                output.write(chunk)
        if Path(temporary).stat().st_size > spec["max_download_bytes"] or digest(Path(temporary)) != spec["sha256"]:
            raise ValueError("supplied judge archive digest mismatch")
        destination = cache / spec["sha256"]
        if destination.exists():
            fetch(spec, cache, True)  # Never silently repair a corrupt cache.
        else:
            os.replace(temporary, destination)
    finally:
        Path(temporary).unlink(missing_ok=True)


def extract_zip(archive, target, limit):
    with zipfile.ZipFile(archive) as bundle:
        entries = bundle.infolist()
        if len(entries) > 100000 or sum(item.file_size for item in entries) > limit:
            raise ValueError("judge archive exceeds expansion limit")
        seen = set()
        for item in entries:
            relative = safe_path(item.filename)
            mode = item.external_attr >> 16
            if relative in seen or stat.S_ISLNK(mode) or stat.S_IFMT(mode) not in {0, stat.S_IFREG, stat.S_IFDIR}:
                raise ValueError("duplicate or special archive entry")
            seen.add(relative)
        for item in entries:
            relative = safe_path(item.filename)
            mode = item.external_attr >> 16
            path = target.joinpath(*relative.parts)
            if item.is_dir():
                path.mkdir(parents=True, exist_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                with bundle.open(item) as source, path.open("xb") as output:
                    shutil.copyfileobj(source, output)
                path.chmod(0o755 if mode & 0o111 else 0o644)


def inventory(target):
    if target.is_symlink() or not target.exists():
        raise ValueError("installed judge is absent or a symlink")
    if target.is_file():
        return {".": digest(target)}
    result = {}
    for item in sorted(target.rglob("*")):
        if item.is_symlink():
            raise ValueError("installed judge contains a symlink")
        if item.is_file():
            result[item.relative_to(target).as_posix()] = {
                "sha256": digest(item), "mode": stat.S_IMODE(item.stat().st_mode)}
    return result


def extract_tar(archive, target, limit, offset=0):
    """Stream regular files; never execute a self-extractor or use extractall.

    The pinned Frama-C tar repeats files as self-hardlinks. Those are accepted
    only as no-ops after the actual file exists. Other links are unsupported.
    """
    with archive.open("rb") as stream:
        stream.seek(offset)
        with tarfile.open(fileobj=stream, mode="r|gz") as bundle:
            total = 0
            seen = set()
            for count, item in enumerate(bundle, 1):
                total += item.size
                if count > 100000 or total > limit:
                    raise ValueError("judge archive exceeds expansion limit")
                if item.isdir() and PurePosixPath(item.name) == PurePosixPath("."):
                    continue
                relative = safe_path(item.name)
                path = target.joinpath(*relative.parts)
                if item.islnk() and safe_path(item.linkname) == relative and relative in seen and path.is_file():
                    continue
                if not (item.isdir() or item.isfile()) or relative in seen:
                    raise ValueError("duplicate or special archive entry")
                seen.add(relative)
                if item.isdir():
                    path.mkdir(parents=True, exist_ok=True)
                else:
                    path.parent.mkdir(parents=True, exist_ok=True)
                    with bundle.extractfile(item) as source, path.open("xb") as output:
                        shutil.copyfileobj(source, output)
                    path.chmod(0o755 if item.mode & 0o111 else 0o644)


def install(name, spec, prefix, cache, offline, lock_digest):
    # Warm caches are always rehashed before trusting any installation.
    archive = fetch(spec, cache, offline)
    prefix.mkdir(parents=True, exist_ok=True)
    target = prefix / spec["destination"]
    receipt = prefix / ("." + name + "-installation.json")
    identity = {"schema_version": 1, "judge": name, "version": spec["version"],
                "archive_sha256": spec["sha256"], "lock_sha256": lock_digest}
    if target.exists() or target.is_symlink() or receipt.exists():
        recorded = json.loads(receipt.read_text())
        if any(recorded.get(key) != value for key, value in identity.items()) or recorded.get("files") != inventory(target):
            raise ValueError("existing judge installation differs; use a new prefix")
        return recorded
    with tempfile.TemporaryDirectory(prefix=".judge-stage-", dir=prefix) as staging:
        prepared = Path(staging) / "payload"
        if spec["format"] == "file":
            shutil.copyfile(archive, prepared)
            prepared.chmod(0o644)
        else:
            prepared.mkdir()
            if spec["format"] == "zip":
                extract_zip(archive, prepared, spec["max_expanded_bytes"])
            else:
                extract_tar(archive, prepared, spec["max_expanded_bytes"], spec.get("payload_offset", 0))
            if not all((prepared / item).is_file() for item in spec["required_files"]):
                raise ValueError("judge archive lacks required executables")
        identity["files"] = inventory(prepared)
        # No replacement: concurrent installers must use distinct prefixes.
        if target.exists() or receipt.exists():
            raise ValueError("installation destination appeared during preparation")
        prepared.rename(target)
        with receipt.open("x") as stream:
            json.dump(identity, stream, sort_keys=True, indent=2)
            stream.write("\n")
    return identity


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    parser.add_argument("--profile", action="append", required=True)
    parser.add_argument("--prefix", type=Path, required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--archive", action="append", default=[], metavar="JUDGE=PATH",
                        help="import a local archive; its locked digest must match")
    parser.add_argument("--archive-url", action="append", default=[], metavar="JUDGE=HTTPS_URL",
                        help="use an operator mirror without changing the locked digest")
    args = parser.parse_args(argv)
    try:
        lock = load_lock(args.lock)
        if platform.system() != "Linux" or platform.machine() not in {"x86_64", "AMD64"}:
            raise ValueError("these judge profiles require Linux x86_64")
        names = sorted({name for profile in args.profile for name in lock["profiles"][profile]})
        for entry in args.archive_url:
            name, separator, url = entry.partition("=")
            if not separator or name not in names or urlparse(url).scheme != "https":
                raise ValueError("archive mirrors require a selected judge and HTTPS URL")
            lock["judges"][name]["url"] = url
        for entry in args.archive:
            name, separator, path = entry.partition("=")
            if not separator or name not in names or not path:
                raise ValueError("archive imports require a selected judge and path")
            seed_archive(lock["judges"][name], Path(path), args.cache)
        for name in names:
            install(name, lock["judges"][name], args.prefix, args.cache, args.offline, digest(args.lock))
            print(f"{name} {lock['judges'][name]['version']}: installed bytes verified")
    except (ValueError, KeyError, OSError, zipfile.BadZipFile, tarfile.TarError) as error:
        parser.exit(1, f"judge installation failed: {error}\n")


if __name__ == "__main__":
    main()
