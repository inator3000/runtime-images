from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

import scripts.scan_exceptions as scan_exceptions
from scripts.scan_exceptions import ExceptionError, evaluate, load, parse_summary

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/node-builder-scan-run16173.md"
NPM_TAR = "/usr/local/lib/node_modules/npm/node_modules/tar"
IMAGE = "gitea.misaka.ai/inator3000/node-builder:sha-" + "a" * 40
REVISION = "a" * 40
EXCEPTED = [
    "GHSA-3wwj-8j6r-q339",
    "GHSA-4pf9-5fpx-xmr6",
    "GHSA-7c32-79xj-j3jp",
]


def statement(**changes: object) -> dict[str, object]:
    base: dict[str, object] = {
        "image": "node-builder",
        "package": "tar",
        "version": "7.5.21",
        "location": NPM_TAR,
        "vulnerabilities": list(EXCEPTED),
        "justification": "build stage only",
        "approved": "2026-12-05",
        "approvedBy": "owner",
        "expires": "2027-01-04",
        "tracking": "https://gitea.misaka.ai/inator3000/runtime-images/issues/38",
    }
    base.update(changes)
    return base


def load_statements(*statements: dict[str, object]) -> list:
    with tempfile.TemporaryDirectory() as raw:
        path = Path(raw) / "exceptions.json"
        path.write_text(
            json.dumps({"schemaVersion": 1, "statements": list(statements)}),
            encoding="utf-8",
        )
        return load(path)


def summary(
    rows: list[tuple[str, str, str, str]],
    *,
    target: str = IMAGE,
    revision: str = REVISION,
    policy: str = "report",
    fixable: int | None = None,
) -> str:
    """A ci-kit summary in the format of tests/fixtures/node-builder-scan-run16173.md."""
    real = FIXTURE.read_text(encoding="utf-8").splitlines()
    head = real[: real.index("| Critical | 0 | 0 |")]
    head = [
        f"- Target: `{target}`" if line.startswith("- Target:")
        else f"- Revision: `{revision}`" if line.startswith("- Revision:")
        else line
        for line in head
    ]
    critical = sum(1 for row in rows if row[0] == "Critical")
    high = len(rows) - critical if fixable is None else fixable - critical
    lines = head + [
        f"| Critical | {critical} | {critical} |",
        f"| High | 72 | {high} |",
        "| Medium | 74 | 14 |",
        "| Low | 12 | 1 |",
        "| Negligible | 54 | 0 |",
        "| Unknown | 0 | 0 |",
        "",
        (
            "Report policy: vulnerability findings do not fail the job. "
            "Scanner/runtime/report errors still fail closed."
            if policy == "report"
            else "Blocking policy: High/Critical findings with a listed fixed "
            "version fail the job. Unfixed findings remain visible."
        ),
    ]
    if not rows:
        return "\n".join(lines + ["", "No High/Critical findings with an available fix."]) + "\n"
    lines += [
        "",
        "### High/Critical findings with an available fix",
        "",
        "| Severity | Vulnerability | Package | Installed | Fixed versions |",
        "| --- | --- | --- | --- | --- |",
    ]
    lines += [f"| {s} | {v} | {p} | {i} | 8.0.0 |" for s, v, p, i in rows]
    return "\n".join(lines) + "\n"


def tar_rows(ids: list[str], version: str = "7.5.21") -> list[tuple[str, str, str, str]]:
    return [("High", vulnerability, "tar", version) for vulnerability in ids]


ONE_COPY = [{"name": "tar", "version": "7.5.21", "path": NPM_TAR}]
TODAY = date(2026, 12, 6)


def gate(text: str, statements: list, inventory=ONE_COPY, today=TODAY):
    findings = parse_summary(text, target=IMAGE, revision=REVISION)
    return evaluate(
        findings, statements, image="node-builder", inventory=inventory, today=today
    )


class ShippedExceptionsTests(unittest.TestCase):
    def test_the_shipped_document_is_valid_for_the_installed_override(self) -> None:
        # A tar override bump without reviewing the statement fails CI here.
        self.assertTrue(load())

    def test_a_tar_bump_makes_the_statement_refuse_to_load(self) -> None:
        manifest = json.loads((ROOT / "versions.json").read_text(encoding="utf-8"))
        manifest["node"]["builder"]["overrides"]["tar"]["version"] = "7.5.25"
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "versions.json"
            path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ExceptionError, "installs 7.5.25"):
                load(manifest_path=path)


class StatementValidationTests(unittest.TestCase):
    def test_refuses_statements_outside_the_narrow_shape(self) -> None:
        cases = {
            "cannot carry": statement(image="python-runtime"),
            "cannot carry ": statement(image="node-runtime"),
            "within 31 days": statement(expires="2027-01-06"),
            "within 31 days ": statement(expires="2026-12-05"),
            "npm's bundled": statement(location="/app/node_modules/tar"),
            "exact x.y.z": statement(version="7.5"),
            "runtime-images issue": statement(
                tracking="https://gitea.misaka.ai/inator3000/ci-kit/issues/1"
            ),
            "unique exact": statement(vulnerabilities=["GHSA-*"]),
            "unique exact ": statement(vulnerabilities=EXCEPTED + EXCEPTED[:1]),
            "unique exact  ": statement(vulnerabilities=[]),
            "needs exactly": {**statement(), "products": ["*"]},
        }
        for message, raw in cases.items():
            with self.subTest(message=message):
                with self.assertRaisesRegex(ExceptionError, message.strip()):
                    load_statements(raw)


class GateTests(unittest.TestCase):
    def test_the_real_run_16173_summary_reads_as_its_sixteen_findings(self) -> None:
        text = FIXTURE.read_text(encoding="utf-8").replace(
            "Blocking policy: High/Critical findings with a listed fixed version "
            "fail the job. Unfixed findings remain visible.",
            "Report policy: vulnerability findings do not fail the job. "
            "Scanner/runtime/report errors still fail closed.",
        )
        target = "gitea.misaka.ai/inator3000/node-builder:sha-" + (
            "fb8f15a5d7eaf6c8f1807c935efce03927384430"
        )
        findings = parse_summary(
            text, target=target, revision="fb8f15a5d7eaf6c8f1807c935efce03927384430"
        )
        self.assertEqual(len(findings), 16)
        self.assertEqual({finding.package for finding in findings}, {"tar"})
        # The shipped statement covers exactly these sixteen, in the one copy.
        accepted, blocking, notes = evaluate(
            findings, load(), image="node-builder", inventory=ONE_COPY, today=TODAY
        )
        self.assertEqual((len(accepted), blocking, notes), (16, [], []))

    def test_the_real_run_16593_summary_is_fully_covered_by_the_shipped_statement(self) -> None:
        # Grype DB 2026-12-09 adds GHSA-343g-5v7x-x325 and GHSA-5qxq-cgm8-6j7r
        # (tar < 8.0.0) to the sixteen of run 16173; the node-builder gate of
        # runtime-images#40 blocked on exactly those two.
        fixture = ROOT / "tests/fixtures/node-builder-scan-run16593.md"
        revision = "59c4c95c231fd742034d8f505530ffa16e769259"
        findings = parse_summary(
            fixture.read_text(encoding="utf-8"),
            target="gitea.misaka.ai/inator3000/node-builder:sha-" + revision,
            revision=revision,
        )
        self.assertEqual(len(findings), 18)
        self.assertEqual({finding.package for finding in findings}, {"tar"})
        accepted, blocking, notes = evaluate(
            findings, load(), image="node-builder", inventory=ONE_COPY, today=date(2026, 12, 9)
        )
        self.assertEqual((len(accepted), blocking, notes), (18, [], []))

    def test_accepts_only_the_listed_advisories_in_the_one_bundled_copy(self) -> None:
        statements = load_statements(statement())
        accepted, blocking, _ = gate(summary(tar_rows(EXCEPTED)), statements)
        self.assertEqual(len(accepted), 3)
        self.assertEqual(blocking, [])

    def test_any_other_finding_still_blocks(self) -> None:
        statements = load_statements(statement())
        rows = tar_rows(EXCEPTED) + [
            ("High", "GHSA-25mm-r35j-6hgm", "tar", "7.5.21"),
            ("Critical", "CVE-2026-0001", "openssl", "3.5.9"),
            ("High", "GHSA-3wwj-8j6r-q339", "minimatch", "10.0.0"),
        ]
        accepted, blocking, _ = gate(summary(rows), statements)
        self.assertEqual(len(accepted), 3)
        self.assertEqual(
            [finding.vulnerability for finding in blocking],
            ["GHSA-25mm-r35j-6hgm", "CVE-2026-0001", "GHSA-3wwj-8j6r-q339"],
        )

    def test_another_tar_version_is_not_covered(self) -> None:
        statements = load_statements(statement())
        _, blocking, _ = gate(summary(tar_rows(EXCEPTED, "7.5.24")), statements)
        self.assertEqual(len(blocking), 3)

    def test_a_second_copy_of_the_package_voids_the_exception(self) -> None:
        statements = load_statements(statement())
        inventory = ONE_COPY + [
            {"name": "tar", "version": "7.5.21", "path": "/opt/app/node_modules/tar"}
        ]
        accepted, blocking, notes = gate(
            summary(tar_rows(EXCEPTED)), statements, inventory=inventory
        )
        self.assertEqual(accepted, [])
        self.assertEqual(len(blocking), 3)
        self.assertIn("exactly one copy", notes[0])

    def test_a_missing_copy_voids_the_exception(self) -> None:
        statements = load_statements(statement())
        _, blocking, _ = gate(summary(tar_rows(EXCEPTED)), statements, inventory=[])
        self.assertEqual(len(blocking), 3)

    def test_from_its_expiry_the_exception_accepts_nothing(self) -> None:
        statements = load_statements(statement())
        accepted, blocking, notes = gate(
            summary(tar_rows(EXCEPTED)), statements, today=date(2027, 1, 4)
        )
        self.assertEqual(accepted, [])
        self.assertEqual(len(blocking), 3)
        self.assertIn("expired on 2027-01-04", notes[0])
        accepted, _, _ = gate(
            summary(tar_rows(EXCEPTED)), statements, today=date(2027, 1, 3)
        )
        self.assertEqual(len(accepted), 3)

    def test_a_clean_scan_passes(self) -> None:
        self.assertEqual(gate(summary([]), load_statements(statement()))[:2], ([], []))

    def test_an_unreadable_or_foreign_summary_fails_closed(self) -> None:
        rows = tar_rows(EXCEPTED)
        cases = {
            "expected image": summary(rows, target=IMAGE.replace("a" * 40, "b" * 40)),
            "expected revision": summary(rows, revision="b" * 40),
            "report-mode": summary(rows, policy="block-fixable-high-critical"),
            "counts 4": summary(rows, fixable=4),
            "truncated": summary(rows) + "\nShowing 3 of 4 actionable findings.\n",
            "exactly one": summary(rows) + summary(rows),
            "header changed": summary(rows).replace("| Fixed versions |", "| Fix |"),
            "malformed": summary(rows).replace("| High | GHSA-3wwj", "| Medium | GHSA-3wwj"),
            "zero fixable": summary([]).replace(
                "No High/Critical findings with an available fix.", ""
            ),
        }
        for message, text in cases.items():
            with self.subTest(message=message):
                with self.assertRaisesRegex(ExceptionError, message):
                    parse_summary(text, target=IMAGE, revision=REVISION)


class CommandLineTests(unittest.TestCase):
    def run_gate(self, text: str, inventory: list) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            exceptions = directory / "exceptions.json"
            exceptions.write_text(
                json.dumps({"schemaVersion": 1, "statements": [statement()]}),
                encoding="utf-8",
            )
            (directory / "summary.md").write_text(text, encoding="utf-8")
            (directory / "inventory.json").write_text(json.dumps(inventory))
            output = io.StringIO()
            with (
                mock.patch.object(scan_exceptions, "EXCEPTIONS", exceptions),
                mock.patch.object(scan_exceptions, "load", lambda: load(exceptions)),
                contextlib.redirect_stdout(output),
                contextlib.redirect_stderr(output),
            ):
                status = scan_exceptions.main(
                    [
                        "gate",
                        "--image", "node-builder",
                        "--summary", str(directory / "summary.md"),
                        "--inventory", str(directory / "inventory.json"),
                        "--target", IMAGE,
                        "--revision", REVISION,
                    ]
                )
            return status, output.getvalue()

    def test_exit_status_tells_pass_block_and_unreadable_apart(self) -> None:
        with mock.patch.object(
            scan_exceptions, "datetime", mock.Mock(now=lambda _: mock.Mock(date=lambda: TODAY))
        ):
            status, output = self.run_gate(summary(tar_rows(EXCEPTED)), ONE_COPY)
            self.assertEqual(status, 0, output)
            rows = tar_rows(EXCEPTED) + [("High", "GHSA-25mm-r35j-6hgm", "tar", "7.5.21")]
            status, output = self.run_gate(summary(rows), ONE_COPY)
            self.assertEqual(status, 1, output)
            self.assertIn("GHSA-25mm-r35j-6hgm", output)
            status, output = self.run_gate("not a ci-kit summary\n", ONE_COPY)
            self.assertEqual(status, 2, output)


if __name__ == "__main__":
    unittest.main()
