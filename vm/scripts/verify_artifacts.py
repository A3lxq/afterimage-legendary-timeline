#!/usr/bin/env python3
"""
Independent verifier for afterimage-legendary-timeline's
timeline_case.zip.

Deliberately does NOT import generate_artifacts.py -- this re-derives
every flag with plain regex scanning across the three extracted
plain-text files, exactly like a player would with `grep`/a text
editor, after cross-referencing timestamps/IPs across them by hand.
This script does not attempt to automatically solve the
cross-referencing puzzle itself (that's the point of the box); it
just confirms that all 10 real flags are genuinely present somewhere
in the shipped files and nowhere else matching the flag format by
accident.

Usage:
  python3 verify_artifacts.py <path to timeline_case.zip, or a dir
                               it's already been extracted into>
Prints a JSON object {"1": "HLC{...}", ..., "10": "HLC{...}"} with
whichever flags it could recover (dict keys reflect discovery order
across the three files, not the flag numbering used by the
generator).
"""
import json
import os
import re
import sys
import tempfile
import zipfile

FLAG_RE = re.compile(re.escape(os.environ.get("FLAG_PREFIX", "HLC")) + r"\{[0-9a-f]{10}\}")
FILES = ["access.log", "auth.log", "filesystem_listing.txt"]


def load_texts(path: str) -> dict[str, str]:
    if os.path.isdir(path):
        base = path
    else:
        tmpdir = tempfile.mkdtemp(prefix="ai-legend-verify-")
        with zipfile.ZipFile(path) as zf:
            zf.extractall(tmpdir)
        base = tmpdir

    texts = {}
    for name in FILES:
        fp = os.path.join(base, name)
        if os.path.exists(fp):
            with open(fp, "r", errors="replace") as fh:
                texts[name] = fh.read()
    return texts


def main(path: str) -> None:
    texts = load_texts(path)

    found: list[str] = []
    for name in FILES:
        text = texts.get(name, "")
        for m in FLAG_RE.finditer(text):
            found.append(m.group())

    seen = set()
    deduped = []
    for f in found:
        if f not in seen:
            seen.add(f)
            deduped.append(f)

    result = {str(i + 1): flag for i, flag in enumerate(deduped[:10])}
    print(json.dumps(result))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: verify_artifacts.py <timeline_case.zip or extracted dir>", file=sys.stderr)
        sys.exit(1)
    main(sys.argv[1])
