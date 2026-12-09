"""FR-20 Rust audit gate: pass a Cargo.lock only on a complete, clean result.

The pinned scanner, cargo-audit 0.23.0, exits 0 on two incomplete results:

- `--deny warnings` denies unmaintained, unsound and yanked warnings but not
  RustSec notices, and no deny option covers them;
- a failed yanked lookup is printed and skipped, and when the crates.io index
  cannot be opened the whole yanked check is skipped, silently under --json.

So the scanner answers only the advisory question. The gate runs the pinned
binary itself, not through cargo, whose aliases and config could replace it,
from a directory the gate owns, with a configuration the gate writes. The JSON
report must show that configuration, a loaded advisory database, no
vulnerabilities and no warnings of any kind. The only exceptions honored are
advisory IDs under [advisories] ignore in the crate's .cargo/audit.toml. The
gate then checks each crates.io package's yanked status itself and passes it
only on a definite "not yanked" answer from the index.
"""
import argparse
import http.client
import json
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import urllib.error
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


SCANNER_VERSION = "0.23.0"  # the release whose behavior this gate compensates for
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"  # the only form cargo writes
INDEX_URL = "https://index.crates.io/"
CRATE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
ADVISORY_ID = re.compile(r"RUSTSEC-\d{4}-\d{4}")
INFORMATIONAL = ("notice", "unmaintained", "unsound")
ATTEMPTS = 3
BACKOFF_SECONDS = 0.5
MAX_INDEX_BYTES = 16 << 20


class Malformed(ValueError):
    pass


def strict_json(text):
    """Parse JSON, refusing duplicate keys and runaway nesting rather than picking a reading."""
    def unique(pairs):
        if len({key for key, _ in pairs}) != len(pairs):
            raise Malformed("duplicate key")
        return dict(pairs)
    try:
        return json.loads(text, object_pairs_hook=unique)
    except RecursionError as error:
        raise Malformed("nested too deeply") from error


def exceptions(crate_dir):
    """Return the advisory IDs the crate's .cargo/audit.toml ignores, and problems with that file."""
    path = crate_dir / ".cargo" / "audit.toml"
    if not path.exists():
        return [], []
    try:
        config = tomllib.loads(path.read_text())
    except (OSError, ValueError) as error:
        return [], [("audit.toml", f"{path} is unreadable: {error}")]
    advisories = config.pop("advisories", {})
    if not isinstance(advisories, dict):
        return [], [("audit.toml", f"{path}: advisories must be a table")]
    ignore = advisories.pop("ignore", [])
    problems = [("audit.toml", f"{path} sets {key}; the only allowed exception is [advisories] ignore")
                for key in [*config, *(f"advisories.{key}" for key in advisories)]]
    if not isinstance(ignore, list) or not all(isinstance(i, str) and ADVISORY_ID.fullmatch(i) for i in ignore):
        return [], problems + [("audit.toml", f"{path}: [advisories] ignore must list RUSTSEC IDs")]
    return ignore, problems


def run(command, cwd, timeout):
    """Return (status, stdout, stderr). Output goes to files, so a lingering child cannot stall the wait."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        status = subprocess.run(command, cwd=cwd, stdout=out, stderr=err, timeout=timeout).returncode
        out.seek(0)
        err.seek(0)
        return status, out.read().decode(errors="replace"), err.read().decode(errors="replace")


def scan(lockfile, scanner, ignore, timeout):
    with tempfile.TemporaryDirectory() as home:
        # An empty project config shadows $CARGO_HOME/audit.toml; the command line carries the rest.
        (Path(home) / ".cargo").mkdir()
        (Path(home) / ".cargo" / "audit.toml").write_text("")
        try:
            _, version, _ = run([*scanner, "--version"], home, 60)
            if version.split()[-1:] != [SCANNER_VERSION]:
                return [("scanner", f"reports version {version.strip()!r}; the gate is written for "
                                    f"cargo-audit {SCANNER_VERSION}")]
            command = [*scanner, "--file", str(lockfile), "--deny", "warnings", "--no-yanked", "--json",
                       *(arg for advisory in ignore for arg in ("--ignore", advisory))]
            status, stdout, stderr = run(command, home, timeout)
        except subprocess.TimeoutExpired as error:
            return [("scanner", f"timed out after {error.timeout:g} s")]
        except OSError as error:
            return [("scanner", f"could not run {shlex.join(scanner)}: {error}")]
    sys.stderr.write(stderr)
    problems = [("scanner", f"exited {status}")] if status else []
    problems += [("scanner", f"stderr: {line.strip()}") for line in stderr.splitlines() if line.strip()]
    try:
        report = strict_json(stdout)
        database, settings, vulnerabilities = report["database"], report["settings"], report["vulnerabilities"]
        listed, warnings = vulnerabilities["list"], report["warnings"]
        if not (isinstance(database, dict) and isinstance(settings, dict) and isinstance(listed, list)
                and isinstance(warnings, dict) and all(isinstance(items, list) for items in warnings.values())):
            raise TypeError
    except (ValueError, LookupError, TypeError):
        return problems + [("scanner", "produced no readable JSON report")]
    count, commit = database.get("advisory-count"), database.get("last-commit")
    if not (type(count) is int and count > 0 and isinstance(commit, str) and commit):
        problems.append(("scanner", f"report shows no loaded advisory database: {database!r}"))
    expected = {"ignore": ignore, "severity": None, "target_arch": [], "target_os": []}
    problems += [("scanner", f"ran with {key}={settings.get(key, '<absent>')!r}, not {want!r}")
                 for key, want in expected.items() if settings.get(key, "<absent>") != want]
    reported = settings.get("informational_warnings")
    if not (isinstance(reported, list) and all(kind in reported for kind in INFORMATIONAL)):
        problems.append(("scanner", f"ran with informational_warnings={reported!r}"))
    found, total = vulnerabilities.get("found"), vulnerabilities.get("count")
    if found is not bool(listed) or type(total) is not int or total != len(listed):
        problems.append(("scanner", f"vulnerability summary found={found!r} count={total!r} "
                                    f"does not match its {len(listed)} listed"))
    print(f"Advisory scan: {count} advisories at {str(commit)[:12]}; {len(listed)} vulnerabilities, "
          f"{sum(map(len, warnings.values()))} warnings; exceptions: {', '.join(ignore) or 'none'}")
    problems += [("vulnerability", describe(entry)) for entry in listed]
    problems += [(kind, describe(entry)) for kind, items in sorted(warnings.items()) for entry in items]
    return problems


def describe(entry):
    entry = entry if isinstance(entry, dict) else {}
    advisory = entry.get("advisory") if isinstance(entry.get("advisory"), dict) else {}
    package = entry.get("package") if isinstance(entry.get("package"), dict) else {}
    return f"{advisory.get('id', '-')} {package.get('name', '?')} {package.get('version', '?')}"


def index_path(name):
    name = name.lower()
    if len(name) <= 2:
        return f"{len(name)}/{name}"
    if len(name) == 3:
        return f"3/{name[0]}/{name}"
    return f"{name[:2]}/{name[2:4]}/{name}"


def fetch(url, timeout):
    """Return the body of a 200 response, or raise TimeoutError once `timeout` seconds have passed.

    The deadline covers the whole request: connect, TLS handshake, status line, headers and body.
    A socket timeout alone bounds only each read. At the deadline a watchdog shuts the request's
    socket down, so the blocked call returns at once. The connection is closed before this
    returns, so no request outlives its call and a retry never overlaps it. Redirects are not
    followed, and HTTPS_PROXY is not consulted.
    """
    parts = urllib.parse.urlsplit(url)
    kind = {"https": http.client.HTTPSConnection, "http": http.client.HTTPConnection}.get(parts.scheme)
    if kind is None:
        raise Malformed(f"unsupported index URL scheme {parts.scheme!r}")
    connection = kind(parts.hostname, parts.port, timeout=timeout)
    expired = threading.Event()

    def expire():
        expired.set()
        if connection.sock is not None:  # None until connected; the check after connect() covers that
            try:
                connection.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    watchdog = threading.Timer(timeout, expire)
    watchdog.start()
    try:
        connection.connect()
        if expired.is_set():
            raise TimeoutError
        connection.request("GET", parts.path or "/", headers={"User-Agent": "rust-audit-gate"})
        response = connection.getresponse()
        if response.status != 200:
            raise urllib.error.HTTPError(url, response.status, "not 200", response.headers, None)
        body = response.read(MAX_INDEX_BYTES + 1)
        if len(body) > MAX_INDEX_BYTES:
            raise Malformed(f"index file over {MAX_INDEX_BYTES} bytes")
        if response.length:
            raise http.client.IncompleteRead(body, response.length)
        if expired.is_set():
            raise TimeoutError  # the shutdown may have cut a body whose length was not declared
        return body
    except Exception:
        if expired.is_set():
            raise TimeoutError(f"no complete response within {timeout:g} s") from None
        raise
    finally:
        watchdog.cancel()
        watchdog.join()
        connection.close()


def yank_status(index_url, name, version, timeout):
    """Return ("ok" | "yanked" | "unknown", detail) from the crate's sparse-index file."""
    url = index_url.rstrip("/") + "/" + index_path(name)
    for attempt in range(ATTEMPTS):
        if attempt:
            time.sleep(BACKOFF_SECONDS * 2 ** (attempt - 1))
        try:
            body = fetch(url, timeout)
            break
        except urllib.error.HTTPError as error:
            failure = f"HTTP {error.code}"
            if error.code != 429 and error.code < 500:
                return "unknown", f"{failure} from {url}"
        except Malformed as error:
            return "unknown", f"{error} from {url}"
        except (OSError, http.client.HTTPException) as error:
            failure = str(getattr(error, "reason", error)) or type(error).__name__
    else:
        return "unknown", f"{failure} from {url} after {ATTEMPTS} attempts"
    try:
        entries = [strict_json(line) for line in body.decode().split("\n") if line.strip()]
    except ValueError:
        return "unknown", f"malformed index file {url}"
    flags = [entry.get("yanked") for entry in entries
             if isinstance(entry, dict) and entry.get("name") == name and entry.get("vers") == version]
    if len(flags) == 1 and flags[0] is False:
        return "ok", ""
    if len(flags) == 1 and flags[0] is True:
        return "yanked", ""
    if not flags:
        return "unknown", f"version not listed in {url}"
    return "unknown", f"unclear yanked flag {flags!r} in {url}"


def check_yanked(lockfile, index_url, timeout):
    try:
        packages = tomllib.loads(lockfile.read_text())["package"]
        if not (isinstance(packages, list) and packages and all(isinstance(p, dict) for p in packages)):
            raise TypeError("a non-empty list of [[package]] tables expected")
    except (OSError, ValueError, LookupError, TypeError) as error:
        return [("lockfile", f"{lockfile} is not a readable Cargo.lock: {error}")]
    problems, targets, local = [], [], []
    for package in packages:
        name, version, source = package.get("name"), package.get("version"), package.get("source")
        label = f"{name} {version}"
        if "source" not in package:
            local.append(label)  # a path or workspace member: not published, so never yanked
        elif source != CRATES_IO:
            problems.append(("yank-unknown", f"{label}: source {source!r} is not crates.io"))
        elif not (isinstance(name, str) and CRATE_NAME.fullmatch(name) and isinstance(version, str) and version):
            problems.append(("yank-unknown", f"{label}: not a crates.io name and version"))
        else:
            targets.append((name, version))
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda target: yank_status(index_url, *target, timeout), targets))
    confirmed = 0
    for (name, version), (state, detail) in zip(targets, results):
        if state == "ok":
            confirmed += 1
        elif state == "yanked":
            problems.append(("yanked", f"{name} {version}"))
        else:
            problems.append(("yank-unknown", f"{name} {version}: {detail}"))
    print(f"Yanked check: {confirmed} of {len(targets)} crates.io packages confirmed not yanked; "
          f"unpublished local packages: {', '.join(local) or 'none'}")
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("lockfile", type=Path)
    parser.add_argument("--index-url", default=INDEX_URL, help="crates.io sparse index root")
    parser.add_argument("--index-timeout", type=float, default=30, help="seconds per index request")
    parser.add_argument("--scanner", default="cargo-audit audit", type=shlex.split,
                        help="scanner command line (tests substitute a stand-in)")
    parser.add_argument("--scanner-timeout", type=float, default=900, help="seconds for the scan")
    args = parser.parse_args(argv)
    lockfile = args.lockfile.resolve()
    ignore, problems = exceptions(lockfile.parent)
    problems += scan(lockfile, args.scanner, ignore, args.scanner_timeout)
    problems += check_yanked(lockfile, args.index_url, args.index_timeout)
    for category, detail in problems:
        print(f"FAIL {category} {detail}")
    print("Rust audit gate:", f"{len(problems)} problem(s)" if problems else "PASS")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
