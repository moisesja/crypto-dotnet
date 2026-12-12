"""Pin the release workflow's admission and publishing wiring."""
from pathlib import Path
import re
import unittest


WORKFLOW = Path(__file__).with_name("workflows") / "release.yml"


class ReleaseWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        jobs = WORKFLOW.read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
        cls.jobs = dict(re.findall(r"(?ms)^  ([\w-]+):\n(.*?)(?=^  [\w-]+:\n|\Z)", jobs))

    def test_admission_checks_out_history_and_runs_before_native_build(self):
        metadata = self.jobs["release-metadata"]
        self.assertRegex(
            metadata,
            r"(?m)^      - uses: actions/checkout@v\d+\n"
            r"        with:\n          fetch-depth: 0$",
        )
        self.assertRegex(metadata, r"(?m)^        run: python3 \.github/check-release-commit\.py$")
        self.assertRegex(self.jobs["natives"], r"(?m)^    needs: \[release-metadata, rust-audit\]$")

    def test_publish_uses_protected_environment(self):
        self.assertRegex(self.jobs["publish"], r"(?m)^    environment: nuget-release$")

    def test_nuget_login_and_push_precede_github_release(self):
        publish = self.jobs["publish"]
        login = publish.index("        uses: NuGet/login@")
        push = publish.index("          dotnet nuget push ")
        release = publish.index("          gh release create ")
        self.assertLess(login, push)
        self.assertLess(push, release)
        self.assertIn("--skip-duplicate", publish[push:release])
        self.assertIn("--verify-tag", publish[release:])


if __name__ == "__main__":
    unittest.main()
