#!/usr/bin/env python3
"""Time-boxed scan exceptions for the shared build-stage images.

ci-kit's blocking image scan has no consumer exception: its OpenVEX input takes
only `fixed` statements, and its own temporary exceptions cover the trusted
Python runtime's CPython. node-builder, a build stage no application ships, can
still carry an advisory that no upstream release fixes yet. For that case only,
`security/scan-exceptions.json` names exact advisories in one exact package
version at one exact location of one image, with an owner approval, a tracking
issue and an expiry at most 31 days after approval.

`gate` runs after ci-kit's scanner in report mode. It reads the scanner's own
Markdown summary (ci-kit at the pinned `ciKit.revision`) and an inventory of
the image's npm packages, and fails unless every fixable High/Critical finding
is covered by an unexpired statement. Anything it cannot read exactly fails
closed: a changed summary format blocks, it never passes.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
EXCEPTIONS = ROOT / "security/scan-exceptions.json"
MANIFEST = ROOT / "versions.json"

# Images a statement may name. A runtime image is shipped inside every
# application, so it can never be excepted here; extending this set is a
# reviewed code change, not a data edit.
EXCEPTABLE_IMAGES = frozenset({"node-builder"})
NPM_ROOT = "/usr/local/lib/node_modules/npm/"
MAX_WINDOW = timedelta(days=31)
TRACKER = re.compile(
    r"https://gitea\.misaka\.ai/inator3000/runtime-images/issues/[1-9][0-9]*"
)
ADVISORY = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|CVE-[0-9]{4}-[0-9]{4,}")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
STATEMENT_KEYS = frozenset(
    {
        "image",
        "package",
        "version",
        "location",
        "vulnerabilities",
        "justification",
        "approved",
        "approvedBy",
        "expires",
        "tracking",
    }
)
ACTIONABLE = ("Critical", "High")


class ExceptionError(ValueError):
    """The exception document or a scan summary is not exactly as required."""


@dataclass(frozen=True)
class Statement:
    image: str
    package: str
    version: str
    location: str
    vulnerabilities: frozenset[str]
    justification: str
    expires: date
    tracking: str


@dataclass(frozen=True)
class Finding:
    severity: str
    vulnerability: str
    package: str
    installed: str


def _string(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ExceptionError(f"{name} must be a non-empty trimmed string")
    return value


def _date(value: Any, name: str) -> date:
    text = _string(value, name)
    try:
        parsed = date.fromisoformat(text)
    except ValueError as error:
        raise ExceptionError(f"{name} must be an ISO date") from error
    if parsed.isoformat() != text:
        raise ExceptionError(f"{name} must be an ISO date")
    return parsed


def _builder_overrides(manifest: dict[str, Any]) -> dict[str, str]:
    overrides = manifest.get("node", {}).get("builder", {}).get("overrides", {})
    return {name: spec.get("version", "") for name, spec in overrides.items()}


def load(
    path: Path = EXCEPTIONS,
    manifest_path: Path = MANIFEST,
) -> list[Statement]:
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or set(document) != {
        "schemaVersion",
        "statements",
    }:
        raise ExceptionError("exceptions need exactly schemaVersion and statements")
    if document["schemaVersion"] != 1:
        raise ExceptionError("exceptions schemaVersion must be 1")
    raw_statements = document["statements"]
    if not isinstance(raw_statements, list):
        raise ExceptionError("statements must be an array")
    overrides = _builder_overrides(
        json.loads(manifest_path.read_text(encoding="utf-8"))
    )
    statements: list[Statement] = []
    seen: set[tuple[str, str]] = set()
    for index, raw in enumerate(raw_statements):
        name = f"statements[{index}]"
        if not isinstance(raw, dict) or set(raw) != STATEMENT_KEYS:
            raise ExceptionError(
                f"{name} needs exactly {', '.join(sorted(STATEMENT_KEYS))}"
            )
        image = _string(raw["image"], f"{name}.image")
        if image not in EXCEPTABLE_IMAGES:
            raise ExceptionError(f"{name}.image {image} cannot carry an exception")
        package = _string(raw["package"], f"{name}.package")
        version = _string(raw["version"], f"{name}.version")
        if not VERSION.fullmatch(version):
            raise ExceptionError(f"{name}.version must be an exact x.y.z version")
        if package in overrides and overrides[package] != version:
            raise ExceptionError(
                f"{name} names {package} {version}, but node-builder installs "
                f"{overrides[package]}; review the statement against the new version"
            )
        location = _string(raw["location"], f"{name}.location")
        if location != f"{NPM_ROOT}node_modules/{package}":
            raise ExceptionError(
                f"{name}.location must be npm's bundled "
                f"{NPM_ROOT}node_modules/{package}"
            )
        vulnerabilities = raw["vulnerabilities"]
        if (
            not isinstance(vulnerabilities, list)
            or not vulnerabilities
            or any(
                not isinstance(item, str) or not ADVISORY.fullmatch(item)
                for item in vulnerabilities
            )
            or len(set(vulnerabilities)) != len(vulnerabilities)
        ):
            raise ExceptionError(
                f"{name}.vulnerabilities must list unique exact GHSA/CVE ids"
            )
        approved = _date(raw["approved"], f"{name}.approved")
        expires = _date(raw["expires"], f"{name}.expires")
        if not approved < expires <= approved + MAX_WINDOW:
            raise ExceptionError(
                f"{name}.expires must fall within {MAX_WINDOW.days} days after approval"
            )
        _string(raw["approvedBy"], f"{name}.approvedBy")
        tracking = _string(raw["tracking"], f"{name}.tracking")
        if not TRACKER.fullmatch(tracking):
            raise ExceptionError(f"{name}.tracking must be a runtime-images issue")
        key = (image, package)
        if key in seen:
            raise ExceptionError(f"{name} repeats {image} {package}")
        seen.add(key)
        statements.append(
            Statement(
                image=image,
                package=package,
                version=version,
                location=location,
                vulnerabilities=frozenset(vulnerabilities),
                justification=_string(raw["justification"], f"{name}.justification"),
                expires=expires,
                tracking=tracking,
            )
        )
    return statements


def _cells(line: str) -> list[str]:
    if not (line.startswith("| ") and line.endswith(" |")):
        raise ExceptionError(f"scan summary row is malformed: {line!r}")
    return [cell.strip() for cell in re.split(r"(?<!\\)\|", line[1:-1])]


def parse_summary(text: str, *, target: str, revision: str) -> list[Finding]:
    """Read ci-kit's report-mode summary for exactly this image and commit."""
    lines = text.splitlines()
    if lines.count("## Grype image scan") != 1:
        raise ExceptionError("expected exactly one ci-kit Grype summary")
    if f"- Target: `{target}`" not in lines:
        raise ExceptionError("scan summary is not for the expected image")
    if f"- Revision: `{revision}`" not in lines:
        raise ExceptionError("scan summary is not for the expected revision")
    if not any(line.startswith("Report policy: ") for line in lines):
        raise ExceptionError("scan summary is not a report-mode scan")
    if any(line.startswith("Showing ") for line in lines):
        raise ExceptionError("scan summary truncated its findings")

    counts_header = "| Severity | Matches | Fix available |"
    if lines.count(counts_header) != 1:
        raise ExceptionError("scan summary lacks its severity counts table")
    counts_start = lines.index(counts_header) + 2
    counts_end = lines.index("", counts_start) if "" in lines[counts_start:] else len(lines)
    fixable = 0
    counted: set[str] = set()
    for line in lines[counts_start:counts_end]:
        for severity in ACTIONABLE:
            if line.startswith(f"| {severity} | "):
                cells = _cells(line)
                if len(cells) != 3 or not cells[2].isdigit():
                    raise ExceptionError(f"severity count row is malformed: {line!r}")
                if severity in counted:
                    raise ExceptionError(f"severity {severity} is counted twice")
                counted.add(severity)
                fixable += int(cells[2])
    if counted != set(ACTIONABLE):
        raise ExceptionError("scan summary lacks the High/Critical counts")

    heading = "### High/Critical findings with an available fix"
    if fixable == 0:
        if heading in lines or (
            "No High/Critical findings with an available fix." not in lines
        ):
            raise ExceptionError("scan summary contradicts its zero fixable count")
        return []
    if lines.count(heading) != 1:
        raise ExceptionError("scan summary lacks its findings table")
    start = lines.index(heading)
    expected_header = [
        "",
        "| Severity | Vulnerability | Package | Installed | Fixed versions |",
        "| --- | --- | --- | --- | --- |",
    ]
    if lines[start + 1 : start + 4] != expected_header:
        raise ExceptionError("scan summary findings table header changed")
    findings: list[Finding] = []
    for line in lines[start + 4 :]:
        if not line:
            break
        cells = _cells(line)
        if len(cells) != 5 or cells[0] not in ACTIONABLE:
            raise ExceptionError(f"finding row is malformed: {line!r}")
        findings.append(Finding(cells[0], cells[1], cells[2], cells[3]))
    if len(findings) != fixable:
        raise ExceptionError(
            f"scan summary lists {len(findings)} fixable findings but counts {fixable}"
        )
    return findings


def evaluate(
    findings: list[Finding],
    statements: list[Statement],
    *,
    image: str,
    inventory: list[dict[str, Any]],
    today: date,
) -> tuple[list[tuple[Finding, Statement]], list[Finding], list[str]]:
    """Split findings into accepted and blocking; notes explain refusals."""
    notes: list[str] = []
    usable: dict[str, Statement] = {}
    for statement in statements:
        if statement.image != image:
            continue
        if today >= statement.expires:
            notes.append(
                f"exception for {statement.package} {statement.version} expired "
                f"on {statement.expires.isoformat()} and accepts nothing "
                f"({statement.tracking})"
            )
            continue
        copies = sorted(
            (str(item.get("path")), str(item.get("version")))
            for item in inventory
            if item.get("name") == statement.package
        )
        if copies != [(statement.location, statement.version)]:
            notes.append(
                f"exception for {statement.package} {statement.version} needs exactly "
                f"one copy at {statement.location}; the image has {copies or 'none'}"
            )
            continue
        usable[statement.package] = statement
    accepted: list[tuple[Finding, Statement]] = []
    blocking: list[Finding] = []
    for finding in findings:
        statement = usable.get(finding.package)
        if (
            statement is not None
            and finding.installed == statement.version
            and finding.vulnerability in statement.vulnerabilities
        ):
            accepted.append((finding, statement))
        else:
            blocking.append(finding)
    return accepted, blocking, notes


def _markdown(
    accepted: list[tuple[Finding, Statement]],
    blocking: list[Finding],
    notes: list[str],
) -> str:
    lines = ["", "### runtime-images scan exceptions", ""]
    if accepted:
        lines += [
            "| Vulnerability | Package | Installed | Expires | Tracking |",
            "| --- | --- | --- | --- | --- |",
        ]
        lines += [
            f"| {finding.vulnerability} | {finding.package} | {finding.installed} "
            f"| {statement.expires.isoformat()} | {statement.tracking} |"
            for finding, statement in accepted
        ]
    else:
        lines.append("No finding was accepted by an exception.")
    lines += [f"- {note}" for note in notes]
    if blocking:
        lines += ["", f"{len(blocking)} fixable High/Critical finding(s) still block:"]
        lines += [
            f"- {finding.severity} {finding.vulnerability} in "
            f"{finding.package} {finding.installed}"
            for finding in blocking
        ]
    else:
        lines.append("")
        lines.append("Every fixable High/Critical finding is accepted; the gate passed.")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check", help="validate security/scan-exceptions.json")
    gate = commands.add_parser("gate", help="gate one report-mode scan summary")
    gate.add_argument("--image", required=True)
    gate.add_argument("--summary", type=Path, required=True)
    gate.add_argument("--inventory", type=Path, required=True)
    gate.add_argument("--target", required=True)
    gate.add_argument("--revision", required=True)
    gate.add_argument("--markdown", type=Path)
    arguments = parser.parse_args(argv)

    try:
        statements = load()
        if arguments.command == "check":
            for statement in statements:
                print(
                    f"{statement.image}: {statement.package} {statement.version} "
                    f"({len(statement.vulnerabilities)} advisories) until "
                    f"{statement.expires.isoformat()}, {statement.tracking}"
                )
            return 0
        findings = parse_summary(
            arguments.summary.read_text(encoding="utf-8"),
            target=arguments.target,
            revision=arguments.revision,
        )
        inventory = json.loads(arguments.inventory.read_text(encoding="utf-8"))
        if not isinstance(inventory, list):
            raise ExceptionError("package inventory must be an array")
        accepted, blocking, notes = evaluate(
            findings,
            statements,
            image=arguments.image,
            inventory=inventory,
            today=datetime.now(UTC).date(),
        )
    except (ExceptionError, OSError, json.JSONDecodeError) as error:
        print(f"scan exceptions: {error}", file=sys.stderr)
        return 2
    report = _markdown(accepted, blocking, notes)
    print(report, end="")
    if arguments.markdown is not None:
        with arguments.markdown.open("a", encoding="utf-8") as summary:
            summary.write(report)
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
