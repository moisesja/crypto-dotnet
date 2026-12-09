# PR #105 third review follow-up for issue #53

[Third review](https://github.com/moisesja/crypto-dotnet/pull/105#pullrequestreview-6260741944) of
`6a05126`. It confirmed that the job split fixes the missing production report. The owner said to
address its follow-ups on this PR's head; the work stays within the approved plan in
`todo20261208-pr105-review-fixes.md`.

## Scope decisions

- **Cancel, don't abandon.** `fetch` runs the request on the calling thread with `http.client`.
  At the deadline a watchdog timer shuts down the request's socket, so the blocked connect, TLS
  handshake or read returns at once. `fetch` closes the connection and joins the watchdog before it
  returns, so no request outlives its call and retries cannot overlap. The pool's 8 workers are then
  the true limit on concurrent requests. `http.client` does not follow redirects, which the gate
  already refused. It also ignores `HTTPS_PROXY`, which CI does not use; behind a proxy the check
  fails closed.
- **The outage control follows what the scanner denies.** The control expects `scanner exited 1`
  exactly when a finding of a kind the scanner denies is reported: a vulnerability, or an
  unmaintained, unsound or yanked warning. A notice alone exits 0. Setup errors and any package
  without the simulated outage result still fail the control.

## Plan

- [x] `fetch` with a watchdog on the calling thread; remove the daemon thread and the redirect handler.
- [x] Stand-in index tracks requests in flight, per path and overall. Add a regression with slow
  headers on one package per worker (8). Across all retries, it requires at most one request per
  package at a time, at most 8 overall, three attempts each, and the elapsed-time bound.
- [x] Shared outage assertion. Keep the real-lockfile test and add the notice-plus-outage
  `personnummer 0.1.0` fixture as a live regression.
- [x] Verify:
  - the new concurrency test fails against the `6a05126` gate;
  - the new live test fails against the `6a05126` assertion;
  - the historical `8e02808` lockfile still passes the control;
  - full unit and live suites;
  - mutants on the watchdog.
- [x] `tasks/lessons.md` (L42).
- [x] Hosted checks; commit, push, reply on #105.

## Review

- **Local suites:** 30 unit tests and 3 live tests pass. unittest reports "Ran 33", including 3 skips
  without the live flag.
- **Concurrency regression:** against the `6a05126` gate it fails. Every package had 3 requests in flight
  at once, where at most 1 is allowed. Mutants:
  - Setting the watchdog's flag without the socket shutdown is killed by the slow-header and
    concurrency tests.
  - Accepting a response read after the deadline is killed by all three slow-response tests. After the
    shutdown, `http.client` can treat the cut response as complete.
- **Notice-plus-outage live regression:** with the `6a05126` expectation (exit 1 for any finding) it
  fails with `[] != ['scanner exited 1']`, as in the review. The historical `8e02808` lockfile still
  passes the control.
- **Real index over HTTPS:** PASS, 69 of 69. Certificate and hostname verification are on, and a
  bad-hostname certificate is refused.
- **Hosted on `9043cef`:** everything passed.
  - [PR audit](https://github.com/moisesja/crypto-dotnet/actions/runs/48320423532): `audit` reported PASS,
    69 of 69, and `gate-tests` ran 30 unit tests and all 3 live tests.
  - [Push audit](https://github.com/moisesja/crypto-dotnet/actions/runs/48320407481).
  - [Build](https://github.com/moisesja/crypto-dotnet/actions/runs/48320423654): macOS, Ubuntu,
    Windows and BBS-absent.
- [Reply on #105](https://github.com/moisesja/crypto-dotnet/pull/105#issuecomment-7553858548).
  The gate and lockfile still need to land on `main` before the next release tag.
