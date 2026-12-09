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

- [ ] `fetch` runs `FETCH` in a child process with the deadline; remove the watchdog.
- [ ] Tests:
  - the slow-body test uses a `Connection: close` response long enough that reading all of it takes
    about 20 s per attempt. The bound becomes the 3-attempt budget plus slack, and at most 1
    request per package may be in flight;
  - a delayed-lookup test requires the deadline to hold, and the attempt's process to be gone
    when `fetch` returns;
  - the no-overlap regression stays.
- [ ] README: the index must be reachable directly; `HTTPS_PROXY` is not used.
- [ ] Verify:
  - the new and tightened tests fail against `9043cef`;
  - full unit and live suites;
  - the real index over HTTPS;
  - the historical lockfile control.
- [ ] Lessons, hosted checks, commit, push, reply on #105.

## Review

(filled in at the end)
