"""Validate release metadata in the tagged checkout before compiling native code."""
import datetime
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


LINK_DEFINITION = re.compile(
    r"^ {0,3}\[[^\]\n]+\]:[ \t]*(?:<[^<>\n]*>|[^<>\s]+)"
    r"""(?:[ \t]+(?:"[^"\n]*"|'[^'\n]*'|\([^()\n]*\)))?[ \t]*$""", re.M)


def main(tag):
    versions = ET.parse("Directory.Build.props").findall(".//NetCryptoVersion")
    if len(versions) != 1 or tag != f"v{versions[0].text}":
        sys.exit(f"{tag} must match NetCryptoVersion in Directory.Build.props")
    version = versions[0].text
    unshipped = Path("src/NetCrypto/PublicAPI.Unshipped.txt").read_text().splitlines()
    if any(line.strip() not in {"", "#nullable enable"} for line in unshipped):
        sys.exit("Promote the unshipped public API entries before releasing")
    changelog = Path("CHANGELOG.md").read_text()
    # Comments and link definitions are Markdown metadata, wherever they appear.
    changelog = re.sub(r"<!--.*?-->", "", changelog, flags=re.S)
    changelog = LINK_DEFINITION.sub("", changelog)
    heading = re.search(rf"^## \[{re.escape(version)}\] - (\d{{4}}-\d{{2}}-\d{{2}})[ \t]*$", changelog, re.M)
    if not heading:
        sys.exit(f"Missing dated changelog heading for {version}")
    datetime.date.fromisoformat(heading[1])
    sections = list(re.finditer(r"^## (.+)$", changelog, re.M))
    if (len(sections) < 2 or sections[0][1].rstrip() != "[Unreleased]"
            or sections[1].start() != heading.start()
            or changelog[sections[0].end():heading.start()].strip()):
        sys.exit("Move pending changes into the dated release heading below [Unreleased]")
    preamble = changelog[:sections[0].start()]
    if re.search(r"^[ \t]*(?:#{2,6}|[-*+]|\d+[.)])[ \t]+", preamble, re.M):
        sys.exit("Move change entries above [Unreleased] into the dated release")
    end = sections[2].start() if len(sections) > 2 else len(changelog)
    notes = changelog[heading.end():end].splitlines()
    if not any(re.search(r"\w", line) and not line.lstrip().startswith("#") for line in notes):
        sys.exit(f"Missing release notes under the dated heading for {version}")


if __name__ == "__main__":
    main(sys.argv[1])
