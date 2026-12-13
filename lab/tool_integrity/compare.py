#!/usr/bin/env python3
"""Compare two offline observations of one deterministic tool call. Python 3.9+."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
LIMIT = 1024 * 1024
REVIEW = {
    "artifact_sha256": "AML.T0115.002",
    "definition": "AML.T0110.000",
    "implementation_sha256": "AML.T0110.001",
    "source": "AML.T0099",
    "response": "AML.T0110.002",
}
FIELDS = {"tool", "request", *REVIEW}


class Inconclusive(Exception):
    """Only use fixed, safe messages here."""


def unique_fields(pairs):
    result = dict(pairs)
    if len(pairs) != len(result):
        raise ValueError
    return result


def read_snapshot(path, pin=None):
    if not path.is_file():
        raise ValueError
    with path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError
    if pin is not None and hashlib.sha256(raw).hexdigest() != pin:
        raise Inconclusive("approved file does not match its pin")
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    if not isinstance(obj, dict) or set(obj) != FIELDS:
        raise ValueError
    for key, value in obj.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError
        value.encode("utf-8")  # Reject unpaired surrogates decoded from JSON escapes.
        if key.endswith("_sha256") and not re.fullmatch("[0-9a-f]{64}", value):
            raise ValueError
    return obj


def compare(approved, observed):
    if any(approved[k] != observed[k] for k in ("tool", "request")):
        raise Inconclusive("tool or request differs")
    changed = [k for k in REVIEW if approved[k] != observed[k]]
    # A different source can explain the same answer change as a different tool.
    # Preserve every observation, but only start with the response if it changed alone.
    first = [k for k in changed if k != "response"] or changed
    return {"changed": changed, "review_first": [REVIEW[k] for k in first]}


def describe(report):
    changes = ", ".join(report["changed"]) or "none"
    review = ", ".join(report["review_first"]) or "none"
    return changes, review


def demo():
    base = read_snapshot(HERE / "approved.json")
    data = read_snapshot(HERE / "data-change.json")
    executable = hashlib.sha256(b"synthetic implementation 2").hexdigest()
    package = hashlib.sha256(b"synthetic release 2").hexdigest()
    examples = [
        ("Control", base),
        ("A. Source and answer", data),
        ("B. Answer alone", dict(base, response=data["response"])),
        ("Edited tool description", dict(base, definition="Look up the store policy.")),
        ("Replaced executable", dict(base, implementation_sha256=executable)),
        ("Repacked release", dict(base, artifact_sha256=package)),
    ]
    print("| Case | Changed evidence | Review first |")
    print("| --- | --- | --- |")
    for name, case in examples:
        changes, review = describe(compare(base, case))
        print(f"| {name} | {changes} | {review} |")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--demo", action="store_true", help="show the six synthetic comparisons")
    parser.add_argument("approved", nargs="?", type=Path)
    parser.add_argument("observed", nargs="?", type=Path)
    parser.add_argument("--pin", help="independently trusted SHA-256 of the approved file")
    parser.add_argument("--json", action="store_true", help="print a machine-readable comparison")
    args = parser.parse_args(argv)
    try:
        if args.demo:
            if args.approved or args.observed or args.pin is not None or args.json:
                parser.error("use --demo on its own")
            demo()
            return 0
        if not args.approved or not args.observed or not args.pin:
            parser.error("provide approved and observed files and --pin, or use --demo")
        approved = read_snapshot(args.approved, args.pin)
        observed = read_snapshot(args.observed)
        report = compare(approved, observed)
    except Inconclusive as exc:
        print(f"Inconclusive. The {exc}.", file=sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError):
        # Never print paths, raw parser errors, data or identifiers from the snapshots.
        print("Inconclusive. A snapshot is missing or invalid.", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report))
    else:
        changes, review = describe(report)
        print(f"Changed evidence  {changes}\nReview first      {review}")
    return int(bool(report["changed"]))


if __name__ == "__main__":
    sys.exit(main())
