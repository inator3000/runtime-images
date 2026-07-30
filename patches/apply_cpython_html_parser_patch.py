#!/usr/bin/env python3

from __future__ import annotations

import hashlib
from pathlib import Path


TARGET = Path("/usr/local/lib/python3.14/html/parser.py")
UPSTREAM_COMMIT = "07efb08123ba9367a7107325adb9d5626dca1ca9"
ORIGINAL_SHA256 = "b8393a95226ab2d01024e5c9f78e3a83cf0b97b22d5be48f90ef6c0fc1bbb80b"
PATCHED_SHA256 = "951b46301862483dbcb3debbbd39b4cef3b85ebe488f86cc2ff667f834dfe523"


REPLACEMENTS = (
    (
        """\
        self.cdata_elem = None
        self._support_cdata = True
        self._escapable = True
        super().reset()
""",
        """\
        self.cdata_elem = None
        self._support_cdata = True
        self._escapable = True
        self._pending = []
        self._pending_len = 0
        self._parse_threshold = 1
        super().reset()
""",
    ),
    (
        """\
        self.rawdata = self.rawdata + data
        self.goahead(0)
""",
        """\
        # Accumulate new data in a list and only join and parse it once
        # enough has piled up.  Rescanning an unparsed buffer (e.g. an
        # unterminated tag) and concatenating onto it on every call would
        # both be quadratic in the input size.
        self._pending_len += len(data)
        if self._pending_len < self._parse_threshold:
            self._pending.append(data)
        else:
            if not self._pending:
                self.rawdata += data
            else:
                self._pending.append(data)
                self.rawdata += ''.join(self._pending)
                self._pending.clear()
            self._pending_len = 0
            n = len(self.rawdata)
            self.goahead(0)
            if len(self.rawdata) < n:
                # Some data was parsed; resume on the next call.
                self._parse_threshold = 1
            else:
                # Nothing was parsed; wait until the buffer doubles.
                self._parse_threshold = len(self.rawdata)
""",
    ),
    (
        """\
    def close(self):
        \"\"\"Handle any buffered data.\"\"\"
        self.goahead(1)
""",
        """\
    def close(self):
        \"\"\"Handle any buffered data.\"\"\"
        if self._pending:
            self.rawdata += ''.join(self._pending)
            self._pending.clear()
            self._pending_len = 0
        self.goahead(1)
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
        raise SystemExit(
            f"refusing to patch unexpected CPython html.parser source: {source_digest}"
        )

    patched = source.decode("utf-8")
    for original, replacement in REPLACEMENTS:
        if patched.count(original) != 1:
            raise SystemExit("CPython html.parser patch context did not match exactly once")
        patched = patched.replace(original, replacement, 1)

    payload = patched.encode("utf-8")
    patched_digest = digest(payload)
    if patched_digest != PATCHED_SHA256:
        raise SystemExit(
            f"CPython html.parser patch produced an unexpected digest: {patched_digest}"
        )
    path.write_bytes(payload)


if __name__ == "__main__":
    apply_patch()
    print(f"applied CPython security backport {UPSTREAM_COMMIT}")
