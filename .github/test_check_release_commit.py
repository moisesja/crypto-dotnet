"""Exercise the release admission command with local history and CI results."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


GUARD = Path(__file__).with_name("check-release-commit.py").resolve()


class ReleaseCommitTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.git("init", "-q", "-b", "main")
        self.commit("Release candidate")
        self.release = self.git("rev-parse", "HEAD")
        self.commit("Later main commit")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.git("checkout", "-q", "--detach", self.release)

        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        gh = bin_dir / "gh"
        gh.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "Path('request.json').write_text(json.dumps(sys.argv[1:]))\n"
            "print(os.environ['MOCK_CI_RESPONSE'])\n"
            "sys.exit(int(os.environ.get('MOCK_CI_EXIT', '0')))\n"
        )
        gh.chmod(0o755)
        self.env = {
            **os.environ,
            "GITHUB_REPOSITORY": "example/netcrypto",
            "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        }
        self.successful_run = {
            "id": 42,
            "head_sha": self.release,
            "head_branch": "main",
            "event": "push",
            "status": "completed",
            "conclusion": "success",
        }

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, text=True).strip()

    def commit(self, subject):
        self.git(
            "-c", "user.name=Release test", "-c", "user.email=release@example.com",
            "commit", "-q", "--allow-empty", "--no-gpg-sign", "-m", subject,
        )

    def guard(self, runs, api_exit=0):
        env = {
            **self.env,
            "MOCK_CI_RESPONSE": json.dumps({"workflow_runs": runs}),
            "MOCK_CI_EXIT": str(api_exit),
        }
        return subprocess.run(
            [sys.executable, GUARD], cwd=self.root, env=env, capture_output=True, text=True
        )

    def test_ancestor_with_exact_successful_main_build_passes(self):
        result = self.guard([self.successful_run])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("(run 42)", result.stdout)
        self.assertEqual(
            json.loads((self.root / "request.json").read_text()),
            [
                "api", "--method", "GET",
                "repos/example/netcrypto/actions/workflows/build.yml/runs",
                "-f", "branch=main",
                "-f", "event=push",
                "-f", f"head_sha={self.release}",
                "-f", "status=success",
            ],
        )

    def test_off_main_commit_is_rejected_before_querying_ci(self):
        self.commit("Separate candidate")
        result = self.guard([self.successful_run])
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("is not on origin/main", result.stderr)
        self.assertFalse((self.root / "request.json").exists())

    def test_missing_origin_main_is_rejected_before_querying_ci(self):
        self.git("update-ref", "-d", "refs/remotes/origin/main")
        result = self.guard([self.successful_run])
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "request.json").exists())
        self.assertIn("Could not verify release commit ancestry", result.stderr)

    def test_nonqualifying_runs_are_rejected(self):
        cases = [
            ("no run", []),
            ("another commit", [{**self.successful_run, "head_sha": "a" * 40}]),
            ("another branch", [{**self.successful_run, "head_branch": "topic"}]),
            ("pull request", [{**self.successful_run, "event": "pull_request"}]),
            ("in progress", [{**self.successful_run, "status": "in_progress", "conclusion": None}]),
            ("failure", [{**self.successful_run, "conclusion": "failure"}]),
        ]
        for name, runs in cases:
            with self.subTest(name=name):
                result = self.guard(runs)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("has no successful build.yml push run on main", result.stderr)

    def test_api_error_fails_admission(self):
        result = self.guard([self.successful_run], api_exit=1)
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
