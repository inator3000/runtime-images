"""Fail unless the standard library ships compiled and loads read-only.

Run inside a runtime image as ``python -I -S -`` on a read-only root with a
writable ``/tmp``. The image sets ``PYTHONDONTWRITEBYTECODE`` and consumers run
it read-only, so a stdlib module without shipped bytecode is compiled again in
every process. ``-I`` keeps the caller's environment out of the result.
"""

import importlib._bootstrap_external as external
import importlib.util
import pathlib
import sys
import sysconfig
import tempfile

compiled = []
source_to_code = external.SourceLoader.source_to_code


def record(self, data, path, *args, **kwargs):
    compiled.append(path)
    return source_to_code(self, data, path, *args, **kwargs)


external.SourceLoader.source_to_code = record
# Prove the recorder sees a source compile before trusting it to see none.
with tempfile.TemporaryDirectory() as scratch:
    (pathlib.Path(scratch) / "bytecode_probe.py").write_text("")
    sys.path.insert(0, scratch)
    import bytecode_probe
    sys.path.remove(scratch)
assert compiled == [bytecode_probe.__file__], compiled
compiled.clear()
import urllib.request  # the fleet healthcheck import
assert not compiled, f"compiled from source on a read-only root: {compiled}"
stdlib = pathlib.Path(sysconfig.get_path("stdlib"))
missing = [
    str(path)
    for path in stdlib.rglob("*.py")
    if not {"idlelib", "tkinter", "turtledemo"} & set(path.relative_to(stdlib).parts)
    and not pathlib.Path(importlib.util.cache_from_source(path)).is_file()
]
assert not missing, f"{len(missing)} stdlib modules ship without bytecode: {missing[:5]}"
