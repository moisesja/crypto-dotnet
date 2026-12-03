"""Exercise the release guard on tagged-checkout fixtures."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


GUARD = Path(__file__).with_name("check-release.py").resolve()
READY = """# Changelog

All notable changes are documented here.

## [Unreleased]

## [2.0.0] - 2026-12-03

### Fixed

- First change.

## [1.0.0] - 2026-10-01

- Older change.
"""


class ReleaseChangelogTests(unittest.TestCase):
    def test_release_shapes(self):
        metadata = "<!-- release links\nmaintained here -->\n[diff]: https://example.org/diff"
        cases = [
            ("release-ready", READY, True),
            ("unreleased metadata", READY.replace("## [Unreleased]", "## [Unreleased]\n" + metadata), True),
            ("compact reference", READY.replace("## [Unreleased]", '## [Unreleased]\n[diff]:<diff> "title"'), True),
            ("visible text after reference", READY.replace("## [Unreleased]", "## [Unreleased]\n[diff]: diff pending fix"), False),
            ("heading whitespace", READY.replace("2026-12-03", "2026-12-03  "), True),
            ("pending note", READY.replace("## [Unreleased]", "## [Unreleased]\n- Pending."), False),
            ("misplaced note", READY.replace("## [Unreleased]", "- Pending.\n\n## [Unreleased]"), False),
            ("empty release", READY.replace("- First change.", ""), False),
            ("metadata-only release", READY.replace("- First change.", metadata), False),
            ("formatting-only release", READY.replace("- First change.", "---\n\n-"), False),
            ("missing unreleased", READY.replace("## [Unreleased]", ""), False),
            ("intervening section", READY.replace("## [Unreleased]", "## [Unreleased]\n## Other"), False),
        ]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "Directory.Build.props").write_text(
                "<Project><NetCryptoVersion>2.0.0</NetCryptoVersion></Project>")
            api = root / "src/NetCrypto/PublicAPI.Unshipped.txt"
            api.parent.mkdir(parents=True)
            api.write_text("#nullable enable\n")
            for name, changelog, accepted in cases:
                with self.subTest(name=name):
                    (root / "CHANGELOG.md").write_text(changelog)
                    result = subprocess.run([sys.executable, GUARD, "v2.0.0"], cwd=root,
                                            capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0 if accepted else 1, result.stderr)


if __name__ == "__main__":
    unittest.main()
