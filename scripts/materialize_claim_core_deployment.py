"""Operator-only receipt materialization; does not authenticate CI or install code."""
import argparse
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pipeline.claim_core_qualification import materialize_deployment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qualification", required=True, type=Path)
    parser.add_argument("--wheel", required=True, type=Path)
    parser.add_argument("--accept-qualification-sha256", required=True)
    parser.add_argument("--accept-wheel-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    receipt = materialize_deployment(args.qualification.read_bytes(), args.wheel.absolute(),
        accepted_qualification_sha256=args.accept_qualification_sha256,
        accepted_wheel_sha256=args.accept_wheel_sha256)
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(receipt, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


if __name__ == "__main__":
    main()
