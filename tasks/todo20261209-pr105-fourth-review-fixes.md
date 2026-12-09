# PR #105 fourth review follow-up for issue #53

Reviews [6262055497](https://github.com/moisesja/crypto-dotnet/pull/105#pullrequestreview-6262055497)
(at `3b0ff36`) and [6269060346](https://github.com/moisesja/crypto-dotnet/pull/105#pullrequestreview-6269060346)
(at `9043cef`; the gate is byte-identical) raise one finding. The owner said to address it on this
PR's head, within the approved plan in `todo20261208-pr105-review-fixes.md`.

**Finding.** The watchdog can only shut down `connection.sock`. That socket is unset during name
lookup and connect, and `http.client` clears it once a closing response takes the socket for its
body. In both phases a worker can run past `--index-timeout`. The slow-body test took 10.4 s
against a budget of about 3 s, and its 30 s bound hid this.

## Scope decisions

- **Cancel at the process boundary.** Each attempt runs in a child Python process (`-I -c`, no
  socket timeout of its own). `subprocess.run(timeout=)` kills and reaps it at the deadline,
  wherever it is waiting, and the OS closes its socket. No request outlives its attempt. This
  replaces the watchdog thread. Starting a process costs tens of milliseconds per request, which is
  negligible against the 8-worker pool.
- **Test seam.** The child's code is the module constant `FETCH`. The delayed-lookup test imports
  the gate and prefixes `FETCH` with a `socket.getaddrinfo` that sleeps. That makes the lookup
  delay deterministic and needs no network.

## Plan

- [x] `fetch` runs `FETCH` in a child process with the deadline; remove the watchdog.
- [x] Tests:
  - the slow-body test uses a `Connection: close` response long enough that reading all of it takes
    about 20 s per attempt. The bound becomes the 3-attempt budget plus slack, and at most 1
    request per package may be in flight;
  - a delayed-lookup test requires the deadline to hold, and the attempt's process to be gone
    when `fetch` returns;
  - the no-overlap regression stays.
- [x] README: the index must be reachable directly; `HTTPS_PROXY` is not used.
- [x] Verify:
  - the new and tightened tests fail against `9043cef`;
  - full unit and live suites;
  - the real index over HTTPS;
  - the historical lockfile control.
- [x] Lessons (L42).
- [x] Hosted checks, commit, push, reply on #105.

## Review

- **Local suites:** 31 unit tests and 3 live tests pass. unittest reports "Ran 34", including 3 skips
  without the live flag.
- **Against `9043cef`:** the closing-body test takes 66.8 s against its 8 s bound. The old `fetch`
  with a 5 s name lookup and a 0.5 s deadline returned after 5.1 s. In the new code the
  delayed-lookup test ends within 3 s, and the attempt's process has been reaped.
- **A bug found by the existing oversize test:** the child process reported a body over the cap as a
  truncated read, which is retried, instead of "too large", which is not. It is fixed: the
  truncation check applies only below the cap.
- **Mutants, each killed:**
  - removing the request timeout is killed by 4 tests, including the lookup and closing-body tests;
  - reporting the cap as truncation, and removing the size check, are killed by the oversize test;
  - removing the truncation check is killed by the truncated-body case.
- **Real index over HTTPS:** PASS, 69 of 69. The historical `8e02808` control passes.
- **Commit slip:** a syntax error in my edit script left the README note, the lesson and this file's
  checkboxes out of `8e6bd0d`. The commit message said the README was updated. The follow-up commit
  adds them. The gate and tests in `8e6bd0d` are complete.
- **Hosted on `b81cdc2`:** everything passed.
  - [PR audit](https://github.com/moisesja/crypto-dotnet/actions/runs/48405686340): `audit` reported PASS,
    69 of 69, and `gate-tests` ran 31 unit tests and 3 live tests.
  - [Push audit](https://github.com/moisesja/crypto-dotnet/actions/runs/48405675359).
  - [Build](https://github.com/moisesja/crypto-dotnet/actions/runs/48405686210): macOS, Ubuntu,
    Windows and BBS-absent.
- [Reply on #105](https://github.com/moisesja/crypto-dotnet/pull/105#issuecomment-7566005976).
  The gate and lockfile still need to land on `main` before the next release tag.
