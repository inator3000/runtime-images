from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GIT = ROOT / "scripts/hermetic_git.sh"


class HermeticGitTests(unittest.TestCase):
    def test_ignores_inherited_git_repository_and_config_injection(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            home = root / "home"
            repository = root / "repository"
            home.mkdir()
            subprocess.run(
                ["/usr/bin/git", "init", "--initial-branch", "main", repository],
                check=True,
                capture_output=True,
                text=True,
            )
            env = {
                **os.environ,
                "GIT_HERMETIC_HOME": str(home),
                "GIT_DIR": str(root / "attacker.git"),
                "GIT_CONFIG_COUNT": "2",
                "GIT_CONFIG_KEY_0": "core.hooksPath",
                "GIT_CONFIG_VALUE_0": str(root / "attacker-hooks"),
                "GIT_CONFIG_KEY_1": "url.https://attacker.invalid/.insteadOf",
                "GIT_CONFIG_VALUE_1": "https://gitea.misaka.ai/",
            }
            result = subprocess.run(
                [str(GIT), "-C", str(repository), "rev-parse", "--git-dir"],
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.stdout.strip(), ".git")
            hooks = subprocess.run(
                [str(GIT), "-C", str(repository), "config", "core.hooksPath"],
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertEqual(hooks.stdout.strip(), "/dev/null")
            rewrite = subprocess.run(
                [
                    str(GIT),
                    "-C",
                    str(repository),
                    "config",
                    "--get",
                    "url.https://attacker.invalid/.insteadOf",
                ],
                env=env,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(rewrite.returncode, 1)


if __name__ == "__main__":
    unittest.main()
