from __future__ import annotations

import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PUBLISHER = ROOT / "scripts/publish_image.sh"
DIGEST = "sha256:" + ("a" * 64)
OTHER_DIGEST = "sha256:" + ("b" * 64)


class PublishImageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.bin = self.root / "bin"
        self.ci_kit = self.root / "ci-kit"
        self.bin.mkdir()
        (self.ci_kit / "scripts").mkdir(parents=True)
        self.trace = self.root / "trace"
        self.curl_count = self.root / "curl-count"
        self._write_executable(
            self.bin / "docker",
            """\
            #!/usr/bin/env bash
            set -euo pipefail
            printf 'docker %s\\n' "$*" >> "${TRACE}"
            if [ "$1 $2" = "image inspect" ]; then
              image="${@: -1}"
              case "${image}" in
                registry.example/*@sha256:*) printf '%s\\n' "${DIGEST_ID}" ;;
                *) printf '%s\\n' "${SOURCE_ID}" ;;
              esac
            elif [ "$1" = push ]; then
              printf 'digest: %s size: 1234\\n' "${REGISTRY_DIGEST}"
            fi
            """,
        )
        self._write_executable(
            self.bin / "curl",
            """\
            #!/usr/bin/env bash
            set -euo pipefail
            printf 'curl %s\\n' "$*" >> "${TRACE}"
            headers=""
            while [ "$#" -gt 0 ]; do
              case "$1" in
                --dump-header) headers="$2"; shift 2 ;;
                *) shift ;;
              esac
            done
            count=0
            if [ -f "${CURL_COUNT}" ]; then
              count="$(cat "${CURL_COUNT}")"
            fi
            count=$((count + 1))
            printf '%s\\n' "${count}" > "${CURL_COUNT}"
            IFS=, read -r -a statuses <<< "${CURL_STATUSES}"
            index=$((count - 1))
            if [ "${index}" -ge "${#statuses[@]}" ]; then
              index=$((${#statuses[@]} - 1))
            fi
            status="${statuses[${index}]}"
            if [ "${status}" = 200 ]; then
              printf 'Docker-Content-Digest: %s\\r\\n' "${REGISTRY_DIGEST}" > "${headers}"
            else
              : > "${headers}"
            fi
            printf '%s' "${status}"
            """,
        )
        parser = self.ci_kit / "scripts/registry_manifest_digest.py"
        parser.write_text(
            textwrap.dedent(
                """\
                import os

                print(os.environ["REGISTRY_DIGEST"])
                """
            )
        )
        self.env = {
            **os.environ,
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "TRACE": str(self.trace),
            "CURL_COUNT": str(self.curl_count),
            "REGISTRY_USER": "fixture-user",
            "REGISTRY_PASSWORD": "fixture-password",
            "SOURCE_ID": DIGEST,
            "DIGEST_ID": DIGEST,
            "REGISTRY_DIGEST": DIGEST,
        }

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def _write_executable(path: Path, source: str) -> None:
        path.write_text(textwrap.dedent(source))
        path.chmod(0o755)

    def run_publisher(
        self,
        *,
        statuses: str,
        mode: str = "publish",
        digest_id: str = DIGEST,
    ) -> subprocess.CompletedProcess[str]:
        env = {**self.env, "CURL_STATUSES": statuses, "DIGEST_ID": digest_id}
        return subprocess.run(
            [
                str(PUBLISHER),
                "python-runtime:sha-" + ("c" * 40),
                "registry.example/inator/python-runtime",
                "3.14.6-r1",
                str(self.ci_kit),
                mode,
            ],
            env=env,
            text=True,
            capture_output=True,
        )

    def test_missing_tag_preflight_does_not_push(self) -> None:
        result = self.run_publisher(statuses="404", mode="preflight")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("docker push", self.trace.read_text())

    def test_missing_tag_is_pushed_and_verified(self) -> None:
        result = self.run_publisher(statuses="404,200")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.strip(),
            "registry.example/inator/python-runtime@" + DIGEST,
        )
        trace = self.trace.read_text()
        self.assertIn("docker push registry.example/inator/python-runtime:3.14.6-r1", trace)
        self.assertIn(
            "docker pull registry.example/inator/python-runtime@" + DIGEST,
            trace,
        )

    def test_existing_exact_tag_is_reused_idempotently(self) -> None:
        result = self.run_publisher(statuses="200")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.strip(),
            "registry.example/inator/python-runtime@" + DIGEST,
        )
        self.assertNotIn("docker push", self.trace.read_text())

    def test_existing_tag_for_different_image_fails_closed(self) -> None:
        result = self.run_publisher(statuses="200", digest_id=OTHER_DIGEST)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "published digest does not match the tested local image",
            result.stderr,
        )
        self.assertNotIn("docker push", self.trace.read_text())


if __name__ == "__main__":
    unittest.main()
