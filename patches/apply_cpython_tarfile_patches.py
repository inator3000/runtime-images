#!/usr/bin/env python3

from __future__ import annotations

import hashlib
from pathlib import Path


TARGET = Path("/usr/local/lib/python3.14/tarfile.py")
UPSTREAM_COMMITS = {
    "CVE-2026-11940": "79c06bd5c6afa3c440d50faf7ee1b147c8832b4c",
    "CVE-2026-11972": "e86666c9dd256d52d0fbef6feb1ea4a51768fdec",
}
ORIGINAL_SHA256 = "6b2bef66f42b7b73a8b0d2100b3a5d74c32a550fa82c55b75d7abb79a76504f4"
PATCHED_SHA256 = "cd40ce00679141627abfea49e2b9fa8245b6af1cdf1e29cb0e45559d08090635"


REPLACEMENTS = (
    (
        """\
            for i in range(blocks):
                self.read(self.bufsize)
            self.read(remainder)
""",
        """\
            for i in range(blocks):
                data = self.read(self.bufsize)
                if not data:
                    break
            self.read(remainder)
""",
    ),
    (
        """\
            try:
                filtered = filter_function(unfiltered, extraction_root)
""",
        """\
            try:
                filter_function(
                    unfiltered.replace(name=tarinfo.name, deep=False),
                    extraction_root)
                filtered = filter_function(unfiltered, extraction_root)
""",
    ),
)


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def apply_patch(path: Path = TARGET) -> None:
    source = path.read_bytes()
    source_digest = digest(source)
    if source_digest == PATCHED_SHA256:
        return
    if source_digest != ORIGINAL_SHA256:
        raise SystemExit(f"refusing to patch unexpected CPython tarfile source: {source_digest}")

    patched = source.decode("utf-8")
    for original, replacement in REPLACEMENTS:
        if patched.count(original) != 1:
            raise SystemExit("CPython tarfile patch context did not match exactly once")
        patched = patched.replace(original, replacement, 1)

    payload = patched.encode("utf-8")
    patched_digest = digest(payload)
    if patched_digest != PATCHED_SHA256:
        raise SystemExit(f"CPython tarfile patch produced an unexpected digest: {patched_digest}")
    path.write_bytes(payload)


if __name__ == "__main__":
    apply_patch()
    commits = ", ".join(UPSTREAM_COMMITS.values())
    print(f"applied CPython security backports {commits}")
