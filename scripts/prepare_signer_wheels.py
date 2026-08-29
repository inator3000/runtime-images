#!/usr/bin/env python3

from __future__ import annotations

import argparse
import base64
import hashlib
import os
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

try:
    from .manifest import load
except ImportError:  # pragma: no cover - direct script execution
    from manifest import load


MAX_WHEEL_BYTES = 32 * 1024 * 1024
SIGNER_WHEELS = ("agentKit", "cryptography", "cffi", "pycparser")
PRIVATE_PACKAGE_HOST = "gitea.misaka.ai"
PRIVATE_PACKAGE_PATH = "/api/packages/inator3000/pypi/files/"


class _RejectRedirects(HTTPRedirectHandler):
    def redirect_request(  # type: ignore[override]
        self,
        request: Request,
        file_pointer: object,
        code: int,
        message: str,
        headers: object,
        new_url: str,
    ) -> Request:
        raise ValueError(f"signer wheel download redirects are forbidden: HTTP {code}")


_OPENER = build_opener(_RejectRedirects())


def _open(request: Request):  # type: ignore[no-untyped-def]
    return _OPENER.open(request, timeout=60)


def _request(url: str) -> Request:
    request = Request(url, headers={"User-Agent": "inator-runtime-images/1"})
    parsed = urlsplit(url)
    if parsed.hostname != PRIVATE_PACKAGE_HOST or not parsed.path.startswith(
        PRIVATE_PACKAGE_PATH
    ):
        return request
    user = os.environ.get("GITEA_PACKAGE_USER", "")
    password = os.environ.get("GITEA_PACKAGE_PASSWORD", "")
    if not user or not password:
        raise ValueError("private signer wheel credentials are required")
    if ":" in user or "\n" in user or "\r" in user:
        raise ValueError("private signer wheel username is invalid")
    if "\n" in password or "\r" in password:
        raise ValueError("private signer wheel password is invalid")
    credential = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
    request.add_header("Authorization", f"Basic {credential}")
    return request


def prepare(output: Path) -> list[Path]:
    if output.exists() and (
        output.is_symlink() or not output.is_dir() or any(output.iterdir())
    ):
        raise ValueError("signer wheel output must be an empty regular directory")
    output.mkdir(parents=True, mode=0o700, exist_ok=True)
    output.chmod(0o700)
    signer = load()["signer"]
    assert isinstance(signer, dict)
    result: list[Path] = []
    for name in SIGNER_WHEELS:
        package = signer[name]
        assert isinstance(package, dict)
        url = str(package["artifact"])
        expected = str(package["sha256"])
        filename = url.rsplit("/", 1)[-1]
        if not filename.endswith(".whl") or "/" in filename or "\\" in filename:
            raise ValueError(f"signer {name} wheel name is unsafe")
        target = output / filename
        request = _request(url)
        digest = hashlib.sha256()
        size = 0
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(target, flags, 0o444)
        try:
            with os.fdopen(descriptor, "wb") as destination, _open(request) as source:
                while chunk := source.read(1024 * 1024):
                    size += len(chunk)
                    if size > MAX_WHEEL_BYTES:
                        raise ValueError(f"signer {name} wheel exceeds safety limit")
                    digest.update(chunk)
                    destination.write(chunk)
                destination.flush()
                os.fsync(destination.fileno())
        except Exception:
            target.unlink(missing_ok=True)
            raise
        if size < 1 or digest.hexdigest() != expected:
            target.unlink(missing_ok=True)
            raise ValueError(f"signer {name} wheel digest does not match versions.json")
        result.append(target)
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    for path in prepare(args.output):
        print(path)


if __name__ == "__main__":
    main()
