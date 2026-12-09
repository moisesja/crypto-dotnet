"""Exercise the Rust audit gate with a stand-in scanner and a local crates.io sparse index.

LiveScannerTests run the real pinned cargo-audit against live RustSec data; set
RUST_AUDIT_GATE_LIVE=1 (the rust-audit workflow does, after installing the scanner).
"""
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import gzip
import importlib.util
import json
import os
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import unittest


GATE = Path(__file__).with_name("rust-audit-gate.py").resolve()
NATIVE_LOCKFILE = GATE.parents[1] / "native/zkryptium-ffi/Cargo.lock"
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
SCANNER_DENIES = ("vulnerability", "unmaintained", "unsound", "yanked")  # what makes --deny warnings exit 1
FAKE_SCANNER = """import json, os, signal, subprocess, sys, time
from pathlib import Path
fixture = Path(sys.argv[1])
if sys.argv[2:] == ["--version"]:
    sys.exit(print((fixture / "version").read_text()))
config = Path(".cargo/audit.toml")
(fixture / "call.json").write_text(json.dumps({
    "argv": sys.argv[2:], "cwd": os.getcwd(), "config": config.read_text() if config.exists() else None}))
sys.stdout.write((fixture / "stdout").read_text())
sys.stderr.write((fixture / "stderr").read_text())
sys.stdout.flush()
behavior = (fixture / "status").read_text()
if behavior == "kill":
    os.kill(os.getpid(), signal.SIGKILL)
if behavior == "hang":
    time.sleep(60)
if behavior == "linger":  # exit 0 but leave a child holding stdout and stderr open
    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    sys.exit(0)
sys.exit(int(behavior))
"""


def crate(name, version, source=CRATES_IO):
    return {"name": name, "version": version, "source": source}


def lockfile(*packages):
    text = "version = 4\n"
    for package in packages:
        text += "\n[[package]]\n" + "".join(f"{key} = {json.dumps(value)}\n" for key, value in package.items())
    return text


def entries(name, versions):
    return "".join(json.dumps({"name": name, "vers": vers, "yanked": yanked}) + "\n"
                   for vers, yanked in versions.items())


def report(vulnerabilities=(), ignore=(), **warnings):
    return {"database": {"advisory-count": 1629, "last-commit": "35cac1c5054654c38bccc4e77818412dd03f1f3d"},
            "lockfile": {"dependency-count": 1},
            "settings": {"target_arch": [], "target_os": [], "severity": None, "ignore": list(ignore),
                         "informational_warnings": ["unmaintained", "unsound", "notice"]},
            "vulnerabilities": {"found": bool(vulnerabilities), "count": len(vulnerabilities),
                                "list": list(vulnerabilities)},
            "warnings": warnings}


def finding(advisory_id, name, version, kind=None):
    advisory = None if advisory_id is None else {"id": advisory_id, "informational": kind}
    return {"kind": kind, "package": {"name": name, "version": version}, "advisory": advisory}


class SparseIndex(ThreadingHTTPServer):
    """Serves path -> [reply, ...]; the last reply repeats. Other paths get `default`.

    A reply is (status, body[, headers[, seconds per body byte[, seconds per head byte]]]).
    `active` and `peak` count requests in flight, per path and overall ("*")."""

    def __init__(self):
        super().__init__(("127.0.0.1", 0), IndexHandler)
        self.routes, self.hits, self.default = {}, Counter(), (404, "")
        self.lock, self.active, self.peak = threading.Lock(), Counter(), Counter()
        self.url = f"http://127.0.0.1:{self.server_address[1]}/"
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def serve(self, path, *replies):
        self.routes[path] = list(replies)

    def crate(self, name, path, versions):
        self.serve(path, (200, entries(name, versions)))


class IndexHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        with self.server.lock:
            self.server.hits[self.path] += 1
            hit = self.server.hits[self.path]
            for key in (self.path, "*"):
                self.server.active[key] += 1
                self.server.peak[key] = max(self.server.peak[key], self.server.active[key])
        try:
            self.respond(hit)
        finally:
            with self.server.lock:
                for key in (self.path, "*"):
                    self.server.active[key] -= 1

    def respond(self, hit):
        replies = self.server.routes.get(self.path, [self.server.default])
        reply = replies[min(hit, len(replies)) - 1]
        status, body, headers, body_delay, head_delay = (*reply, *({}, 0, 0)[len(reply) - 2:])
        data = body if isinstance(body, bytes) else body.encode()
        head = "".join([f"HTTP/1.0 {status} Stand-in\r\n",
                        *(f"{key}: {value}\r\n" for key, value in {"Content-Length": len(data), **headers}.items()),
                        "\r\n"]).encode()
        try:
            for part, delay in ((head, head_delay), (data, body_delay)):
                for piece in [part[i:i + 1] for i in range(len(part))] if delay else [part]:
                    self.wfile.write(piece)
                    self.wfile.flush()
                    time.sleep(delay)
        except OSError:
            pass

    def log_message(self, *args):
        pass


def run_gate(lock, index_url, scanner=None, *options):
    command = [sys.executable, GATE, str(lock), "--index-url", index_url, *options]
    if scanner:
        command += ["--scanner", shlex.join(scanner)]
    result = subprocess.run(command, capture_output=True, text=True, timeout=600)
    failures = [line[len("FAIL "):] for line in result.stdout.splitlines() if line.startswith("FAIL ")]
    return result, failures


class GateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.crate_dir, self.fixture = root / "crate", root / "fixture"
        self.crate_dir.mkdir()
        self.fixture.mkdir()
        (root / "scanner.py").write_text(FAKE_SCANNER)
        self.scanner = [sys.executable, str(root / "scanner.py"), str(self.fixture)]
        self.index = SparseIndex()
        self.addCleanup(self.index.server_close)
        self.addCleanup(self.index.shutdown)
        self.index.crate("serde", "/se/rd/serde", {"1.0.229": True, "1.0.230": False})

    def gate(self, *packages, scanned=None, status=0, stderr="", lock_text=None, index_url=None,
             version="cargo-audit-audit 0.23.0", options=()):
        scanned = report() if scanned is None else scanned
        (self.fixture / "stdout").write_text(scanned if isinstance(scanned, str) else json.dumps(scanned))
        (self.fixture / "stderr").write_text(stderr)
        (self.fixture / "status").write_text(str(status))
        (self.fixture / "version").write_text(version)
        lock = self.crate_dir / "Cargo.lock"
        lock.write_text(lockfile(*packages) if lock_text is None else lock_text)
        result, failures = run_gate(lock, index_url or self.index.url, self.scanner, *options)
        self.assertEqual(result.returncode, 1 if failures else 0, result.stdout + result.stderr)
        return result, failures

    def audit_toml(self, text):
        (self.crate_dir / ".cargo").mkdir(exist_ok=True)
        (self.crate_dir / ".cargo" / "audit.toml").write_text(text)

    # Advisory scan: how the scanner is run

    def test_clean_report_and_confirmed_packages_pass(self):
        result, failures = self.gate(crate("serde", "1.0.230"), {"name": "zkryptium-ffi", "version": "0.1.0"})
        self.assertEqual(failures, [])
        self.assertIn("1 of 1 crates.io packages confirmed not yanked; unpublished local packages: "
                      "zkryptium-ffi 0.1.0", result.stdout)

    def test_scanner_runs_with_the_gates_configuration_only(self):
        self.audit_toml('[advisories]\nignore = ["RUSTSEC-2020-0166"]\n')
        (self.crate_dir / ".cargo" / "config.toml").write_text('[alias]\naudit = ["version"]\n')
        _, failures = self.gate(crate("serde", "1.0.230"), scanned=report(ignore=["RUSTSEC-2020-0166"]))
        self.assertEqual(failures, [])
        call = json.loads((self.fixture / "call.json").read_text())
        self.assertNotEqual(Path(call["cwd"]).resolve(), self.crate_dir.resolve())
        self.assertEqual(call["config"], "", "an empty project audit.toml must shadow $CARGO_HOME/audit.toml")
        self.assertEqual(call["argv"], ["--file", str((self.crate_dir / "Cargo.lock").resolve()), "--deny",
                                        "warnings", "--no-yanked", "--json", "--ignore", "RUSTSEC-2020-0166"])

    def test_default_scanner_is_the_binary_not_cargo(self):
        # cargo would apply aliases and config from the environment; the gate must not go through it.
        bin_dir = self.fixture.parent / "bin"
        bin_dir.mkdir()
        (bin_dir / "cargo-audit").write_text(
            f'#!/bin/sh\n[ "$1" = audit ] && shift\nexec {shlex.join(self.scanner)} "$@"\n')
        (bin_dir / "cargo").write_text('#!/bin/sh\necho "cargo was used" >&2\nexit 3\n')
        for tool in ("cargo-audit", "cargo"):
            (bin_dir / tool).chmod(0o755)
        for name, content in (("stdout", json.dumps(report())), ("stderr", ""), ("status", "0"),
                              ("version", "cargo-audit-audit 0.23.0")):
            (self.fixture / name).write_text(content)
        lock = self.crate_dir / "Cargo.lock"
        lock.write_text(lockfile(crate("serde", "1.0.230")))
        result = subprocess.run([sys.executable, GATE, str(lock), "--index-url", self.index.url],
                                capture_output=True, text=True, timeout=120,
                                env={**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("cargo was used", result.stderr)

    def test_scanner_version_is_pinned(self):
        for version in ("cargo-audit-audit 0.22.1", "cargo-audit-audit 0.23.0-rc1", ""):
            with self.subTest(version=version):
                _, failures = self.gate(crate("serde", "1.0.230"), version=version)
                self.assertEqual(failures, [f"scanner reports version {version!r}; "
                                            "the gate is written for cargo-audit 0.23.0"])

    def test_audit_toml_may_only_ignore_advisories(self):
        cases = {
            "severity": ('[advisories]\nseverity_threshold = "critical"\n', "sets advisories.severity_threshold"),
            "informational": ("[advisories]\ninformational_warnings = []\n", "sets advisories.informational_warnings"),
            "target": ('[target]\nos = "windows"\n', "sets target"),
            "database": ('[database]\npath = "fakedb"\nfetch = false\n', "sets database"),
            "yanked": ("[yanked]\nenabled = false\n", "sets yanked"),
            "output": ('[output]\ndeny = []\n', "sets output"),
            "not an id": ('[advisories]\nignore = ["GHSA-xxxx"]\n', "[advisories] ignore must list RUSTSEC IDs"),
            "not a list": ('[advisories]\nignore = "RUSTSEC-2020-0166"\n', "[advisories] ignore must list"),
            "not a table": ('advisories = 1\n', "advisories must be a table"),
            "not toml": ("[advisories\n", "is unreadable"),
        }
        for name, (text, message) in cases.items():
            with self.subTest(name=name):
                self.audit_toml(text)
                _, failures = self.gate(crate("serde", "1.0.230"))
                self.assertEqual(len(failures), 1, failures)
                self.assertTrue(failures[0].startswith("audit.toml ") and message in failures[0], failures)

    def test_scanner_failure_status_is_preserved(self):
        for status, expected in (("1", "scanner exited 1"), ("kill", "scanner exited -9")):
            with self.subTest(status=status):
                _, failures = self.gate(crate("serde", "1.0.230"), status=status)
                self.assertEqual(failures, [expected])

    def test_any_scanner_stderr_fails(self):
        cases = {
            "error": ("\x1b[1;31merror:\x1b[0m couldn't check if the package is yanked\n",
                      "\x1b[1;31merror:\x1b[0m couldn't check if the package is yanked"),
            "later line": ("Scanning\nerror: x\n", "Scanning"),
            "warning": ("warning: user-defined alias `audit` is shadowing an external subcommand\n",
                        "warning: user-defined alias `audit` is shadowing an external subcommand"),
            "indented": ("   erased\x1b[2K error\n", "erased\x1b[2K error"),
        }
        for name, (stderr, first) in cases.items():
            with self.subTest(name=name):
                _, failures = self.gate(crate("serde", "1.0.230"), stderr=stderr)
                self.assertEqual(failures[0], f"scanner stderr: {first}")
                self.assertEqual(len(failures), len(stderr.strip().splitlines()))

    def test_blank_scanner_stderr_passes(self):
        _, failures = self.gate(crate("serde", "1.0.230"), stderr="\n  \n")
        self.assertEqual(failures, [])

    def test_stalled_scanner_times_out_and_a_lingering_child_does_not_stall_the_gate(self):
        for status, expected in (("hang", ["scanner timed out after 2 s"]), ("linger", [])):
            with self.subTest(status=status):
                started = time.monotonic()
                _, failures = self.gate(crate("serde", "1.0.230"), status=status, options=["--scanner-timeout", "2"])
                self.assertEqual(failures, expected)
                self.assertLess(time.monotonic() - started, 30)

    def test_missing_scanner_fails(self):
        lock = self.crate_dir / "Cargo.lock"
        lock.write_text(lockfile(crate("serde", "1.0.230")))
        result, failures = run_gate(lock, self.index.url, [str(self.crate_dir / "no-such-scanner")])
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(failures), 1)
        self.assertTrue(failures[0].startswith("scanner could not run"), failures)

    # Advisory scan: what the report must show

    def test_every_warning_kind_fails_including_notice(self):
        for kind in ("notice", "unmaintained", "unsound", "yanked", "a-kind-added-later"):
            with self.subTest(kind=kind):
                warning = finding(None if kind == "yanked" else "RUSTSEC-2020-0166", "serde", "1.0.230", kind)
                _, failures = self.gate(crate("serde", "1.0.230"), scanned=report(**{kind: [warning]}))
                expected = "-" if kind == "yanked" else "RUSTSEC-2020-0166"
                self.assertEqual(failures, [f"{kind} {expected} serde 1.0.230"])

    def test_vulnerability_fails(self):
        vulnerability = finding("RUSTSEC-2026-0387", "crypto-bigint", "0.5.5")
        _, failures = self.gate(crate("serde", "1.0.230"), scanned=report([vulnerability]))
        self.assertEqual(failures, ["vulnerability RUSTSEC-2026-0387 crypto-bigint 0.5.5"])

    def test_vulnerability_summary_must_match_its_list(self):
        for found, count in ((True, 0), (False, 3), (True, 3), (False, "0"), (None, 0)):
            with self.subTest(found=found, count=count):
                scanned = report()
                scanned["vulnerabilities"].update(found=found, count=count)
                _, failures = self.gate(crate("serde", "1.0.230"), scanned=scanned)
                self.assertEqual(failures, [f"scanner vulnerability summary found={found!r} count={count!r} "
                                            "does not match its 0 listed"])

    def test_report_must_show_a_loaded_database(self):
        for database in ({"advisory-count": 0, "last-commit": "35cac1c5"}, {"advisory-count": 1629, "last-commit": None},
                         {"advisory-count": True, "last-commit": "x"}, {}):
            with self.subTest(database=database):
                _, failures = self.gate(crate("serde", "1.0.230"), scanned={**report(), "database": database})
                self.assertEqual(failures, [f"scanner report shows no loaded advisory database: {database!r}"])

    def test_report_must_show_the_gates_settings(self):
        cases = {
            "severity": ("severity", "critical", "scanner ran with severity='critical', not None"),
            "target os": ("target_os", ["windows"], "scanner ran with target_os=['windows'], not []"),
            "target arch": ("target_arch", ["wasm32"], "scanner ran with target_arch=['wasm32'], not []"),
            "extra ignore": ("ignore", ["RUSTSEC-2020-0166"], "scanner ran with ignore=['RUSTSEC-2020-0166'], not []"),
            "no notices": ("informational_warnings", ["unmaintained", "unsound"],
                           "scanner ran with informational_warnings=['unmaintained', 'unsound']"),
        }
        for name, (key, value, expected) in cases.items():
            with self.subTest(name=name):
                scanned = report()
                scanned["settings"][key] = value
                _, failures = self.gate(crate("serde", "1.0.230"), scanned=scanned)
                self.assertEqual(failures, [expected])
        scanned = report()
        del scanned["settings"]["severity"]
        _, failures = self.gate(crate("serde", "1.0.230"), scanned=scanned)
        self.assertEqual(failures, ["scanner ran with severity='<absent>', not None"])

    def test_unreadable_report_fails(self):
        def without(*path):
            scanned = report()
            parent = scanned
            for key in path[:-1]:
                parent = parent[key]
            del parent[path[-1]]
            return scanned
        clean = json.dumps(report())
        cases = {"empty": "", "not json": "{", "array": "[]", "two documents": clean + clean,
                 "leading text": "Fetching\n" + clean, "deep nesting": "[" * 100000,
                 "no vulnerability list": without("vulnerabilities", "list"), "no warnings": without("warnings"),
                 "no database": without("database"), "no settings": without("settings"),
                 "warnings not lists": report(notice="RUSTSEC-2020-0166"),
                 "vulnerability list null": {**report(), "vulnerabilities": {"list": None}},
                 "duplicate key": clean[:-1] + ', "warnings": {}}',
                 "duplicate nested key": clean.replace('"list": []', '"list": [{}], "list": []')}
        for name, scanned in cases.items():
            with self.subTest(name=name):
                _, failures = self.gate(crate("serde", "1.0.230"), scanned=scanned)
                self.assertEqual(failures, ["scanner produced no readable JSON report"])

    def test_malformed_findings_still_fail(self):
        scanned = report(notice=["not an object", {"advisory": "x", "package": None}])
        _, failures = self.gate(crate("serde", "1.0.230"), scanned=scanned)
        self.assertEqual(failures, ["notice - ? ?", "notice - ? ?"])

    # Yanked status: every crates.io package needs a definite answer from the index

    def test_index_paths_follow_the_sparse_layout(self):
        names = {"a": "/1/a", "ab": "/2/ab", "abc": "/3/a/abc", "Inflector": "/in/fl/inflector"}
        for name, path in names.items():
            self.index.crate(name, path, {"1.0.0": False})
        _, failures = self.gate(*(crate(name, "1.0.0") for name in names))
        self.assertEqual(failures, [])
        self.assertEqual({path: self.index.hits[path] for path in names.values()},
                         dict.fromkeys(names.values(), 1))

    def test_yanked_version_fails(self):
        _, failures = self.gate(crate("serde", "1.0.229"), crate("serde", "1.0.230"))
        self.assertEqual(failures, ["yanked serde 1.0.229"])

    def test_unconfirmed_status_fails(self):
        url = self.index.url + "se/rd/serde"
        line = '{"name":"serde","vers":"1.0.230","yanked":%s}\n'
        cases = {
            "crate absent": ([(404, "")], "HTTP 404 from " + url),
            "access refused": ([(403, "")], "HTTP 403 from " + url),
            "not a plain 200": ([(203, entries("serde", {"1.0.230": False}))], "HTTP 203 from " + url),
            "redirect": ([(302, "", {"Location": self.index.url + "other"})], "HTTP 302 from " + url),
            "index down": ([(503, "")], "HTTP 503 from " + url + " after 3 attempts"),
            "rate limited": ([(429, "")], "HTTP 429 from " + url + " after 3 attempts"),
            "version absent": ([(200, entries("serde", {"1.0.228": False}))], "version not listed in " + url),
            "version prefix": ([(200, entries("serde", {"1.0.2300": False, "1.0.23": False}))],
                               "version not listed in " + url),
            "empty file": ([(200, "")], "version not listed in " + url),
            "other crate's entry": ([(200, entries("serdex", {"1.0.230": False}))], "version not listed in " + url),
            "name differs in case": ([(200, entries("Serde", {"1.0.230": False}))], "version not listed in " + url),
            "name is a lookalike": ([(200, entries("serdeK", {"1.0.230": False}))],
                                    "version not listed in " + url),
            "malformed line": ([(200, entries("serde", {"1.0.230": False}) + "{oops\n")], "malformed index file " + url),
            "duplicate key": ([(200, '{"name":"serde","vers":"1.0.230","yanked":true,"yanked":false}\n')],
                              "malformed index file " + url),
            "not utf-8": ([(200, gzip.compress(entries("serde", {"1.0.230": False}).encode()))],
                          "malformed index file " + url),
            "truncated": ([(200, entries("serde", {"1.0.230": False}), {"Content-Length": "500"})], url + " after 3 attempts"),
            "flag missing": ([(200, '{"name":"serde","vers":"1.0.230"}\n')], "unclear yanked flag [None] in " + url),
            "listed twice": ([(200, entries("serde", {"1.0.230": False}) * 2)],
                             "unclear yanked flag [False, False] in " + url),
        }
        for flag in ("0", "0.0", "-0.0", "1", "null", '"false"'):
            cases[f"flag {flag}"] = ([(200, line % flag)], f"unclear yanked flag [{json.loads(flag)!r}] in {url}")
        for name, (replies, detail) in cases.items():
            with self.subTest(name=name):
                self.index.serve("/se/rd/serde", *replies)
                self.index.hits.clear()
                _, failures = self.gate(crate("serde", "1.0.230"))
                self.assertEqual(len(failures), 1, failures)
                self.assertTrue(failures[0].startswith("yank-unknown serde 1.0.230: ") and failures[0].endswith(detail),
                                failures)

    def test_line_separators_inside_strings_are_not_line_breaks(self):
        body = '{"name":"serde","vers":"1.0.230","yanked":false,"features":{"a b":[]}}\n'
        self.index.serve("/se/rd/serde", (200, body))
        _, failures = self.gate(crate("serde", "1.0.230"))
        self.assertEqual(failures, [])

    def test_slow_closing_body_times_out(self):
        # A closing response hands its socket to the body read; the deadline must still end it.
        # Reading the whole body takes about 20 s per attempt. The budget is 3 x 0.5 s plus 1.5 s backoff.
        body = entries("serde", {"1.0.230": False}) + "\n" * 350
        self.index.serve("/se/rd/serde", (200, body, {"Connection": "close"}, 0.05))
        started = time.monotonic()
        _, failures = self.gate(crate("serde", "1.0.230"), options=["--index-timeout", "0.5"])
        elapsed = time.monotonic() - started
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("no complete response within 0.5 s", failures[0])
        self.assertTrue(failures[0].endswith("after 3 attempts"), failures)
        self.assertEqual((self.index.hits["/se/rd/serde"], self.index.peak["/se/rd/serde"]), (3, 1))
        self.assertLess(elapsed, 8)

    def test_slow_headers_time_out(self):
        # Header bytes keep arriving, so no single read times out; the request as a whole must.
        self.index.serve("/se/rd/serde", (200, entries("serde", {"1.0.230": False}), {"X-Pad": "a" * 1000}, 0, 0.02))
        started = time.monotonic()
        _, failures = self.gate(crate("serde", "1.0.230"), options=["--index-timeout", "0.5"])
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("no complete response within 0.5 s", failures[0])
        self.assertLess(time.monotonic() - started, 10)

    def test_timed_out_requests_end_before_their_retry(self):
        # One package per gate worker, each answering so slowly that every attempt times out.
        # A timed-out request must release its connection before the retry: never two requests
        # for one package in flight, never more than the 8 workers overall.
        self.index.default = (200, "", {"X-Pad": "a" * 1000}, 0, 0.02)
        names = [f"crate-{number}" for number in range(8)]
        started = time.monotonic()
        _, failures = self.gate(*(crate(name, "1.0.0") for name in names), options=["--index-timeout", "0.5"])
        elapsed = time.monotonic() - started
        self.assertEqual(len(failures), 8, failures)
        self.assertTrue(all("no complete response within 0.5 s from" in f and f.endswith("after 3 attempts")
                            for f in failures), failures)
        paths = [f"/cr/at/{name}" for name in names]
        self.assertEqual({path: self.index.hits[path] for path in paths}, dict.fromkeys(paths, 3))
        self.assertEqual({path: self.index.peak[path] for path in paths}, dict.fromkeys(paths, 1))
        self.assertLessEqual(self.index.peak["*"], 8)
        self.assertLess(elapsed, 15)

    def test_oversized_index_file_fails(self):
        self.index.serve("/se/rd/serde", (200, b" " * ((16 << 20) + 1) + entries("serde", {"1.0.230": False}).encode()))
        _, failures = self.gate(crate("serde", "1.0.230"))
        self.assertEqual(failures, [f"yank-unknown serde 1.0.230: index file over {16 << 20} bytes from "
                                    f"{self.index.url}se/rd/serde"])

    def test_unreachable_index_fails_every_package(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        _, failures = self.gate(crate("serde", "1.0.230"), crate("zeroize", "1.8.2"),
                                index_url=f"http://127.0.0.1:{port}/")
        self.assertEqual([failure.split(":")[0] for failure in failures],
                         ["yank-unknown serde 1.0.230", "yank-unknown zeroize 1.8.2"])
        self.assertTrue(all("after 3 attempts" in failure for failure in failures), failures)

    def test_transient_index_error_is_retried(self):
        self.index.serve("/se/rd/serde", (503, ""), (200, entries("serde", {"1.0.230": False})))
        _, failures = self.gate(crate("serde", "1.0.230"))
        self.assertEqual(failures, [])
        self.assertEqual(self.index.hits["/se/rd/serde"], 2)

    def test_packages_the_index_cannot_vouch_for_fail(self):
        cases = {
            "git source": (crate("serde", "1.0.230", "git+https://github.com/example/serde?rev=1#0123"),
                           "serde 1.0.230: source 'git+https://github.com/example/serde?rev=1#0123' is not crates.io"),
            "other registry": (crate("serde", "1.0.230", "registry+https://example.org/index"),
                               "serde 1.0.230: source 'registry+https://example.org/index' is not crates.io"),
            "sparse spelling": (crate("serde", "1.0.230", "sparse+https://index.crates.io/"),
                                "serde 1.0.230: source 'sparse+https://index.crates.io/' is not crates.io"),
            "empty source": (crate("serde", "1.0.230", ""), "serde 1.0.230: source '' is not crates.io"),
            "list source": (crate("serde", "1.0.230", ["x"]), "serde 1.0.230: source ['x'] is not crates.io"),
            "path in name": (crate("../se/rd/serde", "1.0.230"),
                             "../se/rd/serde 1.0.230: not a crates.io name and version"),
            "trailing path": (crate("serde/../x", "1.0.230"), "serde/../x 1.0.230: not a crates.io name and version"),
            "empty version": (crate("serde", ""), "serde : not a crates.io name and version"),
            "number version": (crate("serde", 1), "serde 1: not a crates.io name and version"),
            "missing name": ({"version": "1.0.230", "source": CRATES_IO},
                             "None 1.0.230: not a crates.io name and version"),
        }
        for name, (package, detail) in cases.items():
            with self.subTest(name=name):
                _, failures = self.gate(package)
                self.assertEqual(failures, [f"yank-unknown {detail}"])

    def test_unreadable_lockfile_fails(self):
        cases = {"not toml": "[[package]\n", "no packages": "version = 4\n", "empty package list": "package = []\n",
                 "packages not tables": "package = [1]\n", "only unused patches": '[[patch.unused]]\nname = "x"\n'}
        for name, text in cases.items():
            with self.subTest(name=name):
                _, failures = self.gate(lock_text=text)
                self.assertEqual(len(failures), 1, failures)
                self.assertTrue(failures[0].startswith("lockfile "), failures)

    def test_every_problem_is_reported_together(self):
        notice = finding("RUSTSEC-2020-0166", "personnummer", "0.1.0", "notice")
        _, failures = self.gate(crate("serde", "1.0.229"), crate("personnummer", "0.1.0"),
                                scanned=report(notice=[notice]), status=1)
        self.assertEqual(failures, [
            "scanner exited 1",
            "notice RUSTSEC-2020-0166 personnummer 0.1.0",
            "yanked serde 1.0.229",
            "yank-unknown personnummer 0.1.0: HTTP 404 from " + self.index.url + "pe/rs/personnummer",
        ])


def load_gate():
    sys.dont_write_bytecode = True  # keep .github/ free of __pycache__
    spec = importlib.util.spec_from_file_location("rust_audit_gate", GATE)
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    return gate


class FetchTests(unittest.TestCase):
    def test_deadline_holds_during_name_lookup(self):
        # The lookup runs before any socket exists, so only ending the attempt's process can stop it.
        gate = load_gate()
        with tempfile.TemporaryDirectory() as temp:
            pid_file = Path(temp) / "pid"
            gate.FETCH = (f"import os, socket, time\nopen({str(pid_file)!r}, 'w').write(str(os.getpid()))\n"
                          "socket.getaddrinfo = lambda *args, **kwargs: time.sleep(60)\n" + gate.FETCH)
            started = time.monotonic()
            with self.assertRaisesRegex(TimeoutError, r"no complete response within 0\.5 s"):
                gate.fetch("https://index.crates.io/se/rd/serde", 0.5)
            self.assertLess(time.monotonic() - started, 3)
            with self.assertRaises(ProcessLookupError):  # killed and reaped before fetch returned
                os.kill(int(pid_file.read_text()), 0)


@unittest.skipUnless(os.environ.get("RUST_AUDIT_GATE_LIVE") == "1",
                     "set RUST_AUDIT_GATE_LIVE=1 to run the pinned scanner against live RustSec data")
class LiveScannerTests(unittest.TestCase):
    """The real pinned cargo-audit and live RustSec data; only the crates.io index is a stand-in."""

    def setUp(self):
        self.index = SparseIndex()
        self.addCleanup(self.index.server_close)
        self.addCleanup(self.index.shutdown)

    def test_notice_only_lockfile_fails_on_the_notice(self):
        # cargo-audit 0.23.0 exits 0 on this lockfile under --deny warnings (PR #105 review).
        self.index.crate("personnummer", "/pe/rs/personnummer", {"0.1.0": False})
        with tempfile.TemporaryDirectory() as temp:
            lock = Path(temp) / "Cargo.lock"
            lock.write_text(lockfile(crate("personnummer", "0.1.0")))
            # Were the gate to go through cargo, this alias would replace the scanner.
            (Path(temp) / ".cargo").mkdir()
            (Path(temp) / ".cargo" / "config.toml").write_text('[alias]\naudit = ["version"]\n')
            result, failures = run_gate(lock, self.index.url)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(failures, ["notice RUSTSEC-2020-0166 personnummer 0.1.0"], result.stdout + result.stderr)

    def assert_registry_outage(self, lock):
        """Gate `lock` with live RustSec data and an index that answers 503; return the failures.

        This control is about the registry. Advisory findings belong to the production audit and
        must not fail it: the scanner exits 1 exactly when it reports a kind it denies, and 0 for
        a notice alone. Setup errors, and any package without the outage result, still fail it."""
        self.index.default = (503, "")
        result, failures = run_gate(lock, self.index.url)
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 1, output)
        self.assertRegex(result.stdout, r"Advisory scan: [1-9]\d* advisories at [0-9a-f]{12};", output)
        setup = ("scanner ", "lockfile ", "audit.toml ")
        denied = [f for f in failures if f.split()[0] in SCANNER_DENIES]
        self.assertEqual([f for f in failures if f.startswith(setup)], ["scanner exited 1"] if denied else [], output)
        packages = tomllib.loads(lock.read_text())["package"]
        published = sorted(f"{p['name']} {p['version']}" for p in packages if p.get("source") == CRATES_IO)
        unknown = sorted(f.removeprefix("yank-unknown ").split(":")[0] for f in failures
                         if f.startswith("yank-unknown ") and "HTTP 503" in f)
        self.assertGreater(len(published), 0)
        self.assertEqual(unknown, published, output)
        self.assertIn(f"Yanked check: 0 of {len(published)} crates.io packages confirmed", result.stdout)
        return failures

    def test_registry_unavailable_fails_with_rustsec_data_present(self):
        # cargo-audit 0.23.0 prints each failed yanked lookup and exits 0 (PR #105 review).
        self.assert_registry_outage(NATIVE_LOCKFILE)

    def test_registry_unavailable_with_only_a_notice(self):
        # The scanner exits 0 on a notice alone, so the control must not require exit 1 (third #105 review).
        with tempfile.TemporaryDirectory() as temp:
            lock = Path(temp) / "Cargo.lock"
            lock.write_text(lockfile(crate("personnummer", "0.1.0")))
            failures = self.assert_registry_outage(lock)
        self.assertEqual([f.split(":")[0] for f in failures],
                         ["notice RUSTSEC-2020-0166 personnummer 0.1.0", "yank-unknown personnummer 0.1.0"])

if __name__ == "__main__":
    unittest.main()
