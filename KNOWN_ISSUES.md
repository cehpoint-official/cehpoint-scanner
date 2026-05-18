# Known Issues & Roadmap

> **Read this before shipping a scan to a client.** This file is the
> single source of truth for known defects, false-positive risks, and
> work-in-progress modules in the scanner. Every issue is tagged with the
> file path, line number, fix sketch, priority, and acceptance criteria
> a developer needs to close it.

This document came out of an end-to-end competency audit on 2026-05-18.
The scanner is **credible and production-capable for authorized scans
where the operator triages findings before delivery**. It is **not**
"100% perfect" — six issues remain that an attacker, an auditor, or a
client could legitimately call out.

If you fix one, **update this file in the same PR**: move the item to
the "Fixed" section at the bottom with the commit hash.

---

## Severity legend

| Tag | Meaning |
|---|---|
| `[P0]` | Wrong-answer bug. Will produce false-positive Critical findings against perfectly-patched targets, or silently miss real ones. Fix before next client scan. |
| `[P1]` | Capability advertised in docs but disabled / no-op in code. Either re-enable or remove the claim. |
| `[P2]` | Quality / robustness issue. Won't break a scan but will erode trust over time. |
| `[P3]` | Improvement / new capability. Not blocking. |

---

## Open issues

### `[P1]` 3. Blind XXE / blind SSRF are advertised but disabled

**File:** [`scanner/xxe_scanner.py:54`](scanner/xxe_scanner.py)

**Status: documented — OAST infrastructure still needed.**

`_test_blind_oob` is now a no-op **with a full developer re-enable guide**
in its docstring (interactsh server setup, `oast_client.py` API,
`--oast-server` flag, and README update steps). It no longer silently
claims blind XXE works.

The fix for the *underlying gap* (real OAST integration) still requires:

**Path A (preferred):** Use a self-hosted
[interactsh](https://github.com/projectdiscovery/interactsh) server
or a paid service (Burp Collaborator). Implement:

- `scanner/oast_client.py` with a `register_session()` →
  `get_callback_url()` → `poll_results(timeout)` flow.
- A `--oast-server URL` CLI flag in `cli/parser.py`.
- Restore `_test_blind_oob` in xxe_scanner.py and add equivalent calls
  in `injection_engine.test_ssrf` and `test_xxe`.
- Document in README how to bring up an interactsh server.

**Path B (lower-effort — DNS-only canary):** Generate a unique
subdomain of an attacker-controlled domain, embed it in payloads, then
poll a DNS log endpoint or check passive DNS for resolution attempts.
Less reliable but ships without external dependencies.

**Acceptance criteria.**

- Run against a deliberately-vulnerable XXE target (e.g. WebGoat's
  blind-XXE challenge) → finding emitted with the callback URL as
  evidence.
- Update the README's "What this scanner does" to either describe the
  working implementation or remove the blind-XXE claim entirely.

---

### `[P1]` 4. `tests/integration/test_dvwa.py` has never been executed

**File:** [`tests/integration/test_dvwa.py`](tests/integration/test_dvwa.py)
+ [`docker-compose.yml`](docker-compose.yml)

**Problem.** The integration suite is wired and the docker-compose
file lives in the repo, but no CI job runs it and no developer has
manually invoked it. The 138 unit tests all run in isolation — they
assert that code parses, classes instantiate, regexes match, and
false-positive guards trigger. **None of them prove the scanner finds
a real bug on a real vulnerable app.**

**Fix sketch.**

1. Add `.github/workflows/integration.yml` that runs:
   ```yaml
   - run: docker compose up -d
   - run: sleep 45   # DVWA needs ~30s to seed its DB
   - run: pytest tests/integration -v -m integration
   ```
2. Register the `integration` mark in `pyproject.toml` /
   `setup.cfg` so the `PytestUnknownMarkWarning` goes away.
3. Expand `test_dvwa.py` with at least:
   - `test_dvwa_low_sqli_is_detected` — login at security=low, hit
     `/vulnerabilities/sqli/?id=1`, assert SQLi finding.
   - `test_juice_shop_xss_search` — Juice Shop's `/#/search?q=<script>`
     stored-XSS challenge, assert finding.
   - `test_dvwa_command_injection_is_detected` — `/vulnerabilities/exec/`
     with `127.0.0.1 ; id`, assert CMDi finding.

**Acceptance criteria.**

- All three integration tests pass against the docker-compose stack.
- CI badge in README updated to show integration-suite status.
- Until this passes, *no* claim of "detects X vulnerability" should
  appear in the docs without an explicit "(unit-test only)" qualifier.

---

### `[P2]` 5. Silent `except: pass` swallows real errors

**Files:**
- `scanner/vulnerability_scanner.py` — **120** bare `except:` clauses
- `scanner/injection_engine.py` — 67
- `scanner/verifier.py` — 45
- `scanner/auth_scanner.py` — 36
- `scanner/exploit_validator.py` — 27

**Problem.** When the scanner runs against a real target, network
errors, parse errors, malformed responses, missing keys — all get
swallowed silently. The user sees "Scan complete!" while the scanner
actually crashed mid-pipeline and produced no findings for that path.
This is the #1 reason a scan can "succeed" while missing real bugs.

**Fix sketch.**

1. In each top offender, replace `except:` with specific exception
   types: `except (requests.RequestException, ValueError, KeyError,
   AttributeError)`.
2. Route to the existing `StructuredLogger` in `utils/helpers.py` at
   `DEBUG` level so the failure is at least audit-trail visible.
3. Bare `except:` should remain only in the *outermost* phase
   wrappers in `orchestrator.py` (which already exist and serve a
   purpose: keeping one phase's crash from killing the others).

**Acceptance criteria.**

- `grep -rn "except:" scanner/ | wc -l` drops below 20 (from current
  >350).
- Run a scan with `--verbose` and the log shows real error context for
  any failing probe.
- No reduction in finding count on the DVWA / Juice Shop integration
  suite.

---

### `[P2]` 6. Hardcoded vendor CVE dictionary (offline-fallback gating needed)

**File:** [`scanner/dependency_scanner.py:5-21`](scanner/dependency_scanner.py)

**Status: partially mitigated.** `KNOWN_VULN_PACKAGES` now has an
`OFFLINE_FALLBACK_ENABLED` guard and a detailed warning block explaining
it is **offline fallback only** and OSV.dev is authoritative. Findings from
this path are tagged `[offline-fallback]` in their `type` field so triage
tools can filter them.

**Remaining work to fully close:**

**Path A (preferred):** Wire the `OFFLINE_FALLBACK_ENABLED` guard to the
result of the OSV.dev call: only inject the static entry when OSV.dev
returned zero results for that package. Add a per-call LRU cache on
`_query_osv_v2` to survive rate-limiting. Once this is done, set
`OFFLINE_FALLBACK_ENABLED = False` by default.

**Acceptance criteria.**

- A scan against a `requirements.txt` containing a fresh CVE
  (e.g. published in the last 90 days) reports it correctly.
- A scan against a stale `log4j-core-2.14.1` `pom.xml` produces
  exactly one Critical finding (not two).

---

### `[P3]` 7. No multi-user session tester

**Problem.** The scanner can scan with a single authenticated session
(`--cookie`, `--username`/`--password`) but has no way to test
broken-access-control by *comparing* two sessions. Most real IDOR
findings come from "User A can see User B's resource" — which requires
authenticating as both.

**Fix sketch.** Add `--cookie-a SESSION_A --cookie-b SESSION_B`. The
verifier picks an endpoint discovered with session A, replays it with
session B, and reports IDOR if B receives a 200 with the same body
length / structure.

---

### `[P3]` 8. No Burp / proxy log ingest

**Problem.** Pentesters routinely have a list of in-scope endpoints
from a Burp browse session. There's no way to feed those URLs to the
scanner directly — it always starts from the homepage and crawls
outward.

**Fix sketch.** Add `--targets-file FILE` (one URL per line) and
`--burp-xml FILE` (Burp's "save items" XML export). Both seed the
crawler queue and skip the auto-discovery phase.

---

### `[P3]` 9. No SSTI / XSS / SQLi testing on HTTP headers

**Problem.** The injection engine tests query parameters and form
inputs but not `User-Agent`, `Referer`, `X-Forwarded-For`,
`X-Forwarded-Host`, custom headers. Many real bugs (host-header
injection, SSTI in `X-Forwarded-Host`-reflected error pages, SSRF in
header-based callbacks) live there.

**Fix sketch.** Extend `injection_engine.py` to iterate the same payload
set across a curated header list when a header-reflection observation is
made on the baseline request.

---

## Fixed

> Move items here as they get closed. Include the commit hash and date
> so the audit trail is intact.

| When | Issue | Commit |
|---|---|---|
| 2026-05-18 | Fake CVE database (placeholder IDs like CVE-2024-1234) | `e8891de` |
| 2026-05-18 | Fake OpenRouter model IDs + `$500K-$2M` business-impact template | `e8891de` |
| 2026-05-18 | 5 "dedicated scanners" imported but never called by orchestrator | `e8891de` |
| 2026-05-18 | Auto-flipping `verified=True` for missing-header observations | `e8891de` |
| 2026-05-18 | Fake `oast.fun` blind-OOB integration (replaced with explicit no-op + tracked here as P1 #3) | `9664b99` |
| 2026-05-18 | `--rate-limit` was decorative (didn't apply to per-module sessions) | `a7514bc` |
| 2026-05-18 | `run.bat` silently closed after Playwright check | `eac53b9` |
| 2026-05-18 | DOCX generator crashed on `NameError: name 'summary' is not defined` | `d0e61d2` |
| 2026-05-18 | False-positive `robots.txt` / `sitemap.xml` / WHOIS / Google-dork findings | `54bcddd` |
| 2026-05-18 | Fabricated `PCI DSS 92%` compliance percentages | `54bcddd` |
| 2026-05-18 | Crawler hit 1 page / 0 forms / 0 endpoints on normal sites (NameError + batch bug) | `adb9263` |
| 2026-05-18 | No WordPress-specific scanner despite WP being ~43% of the web | `adb9263` |
| 2026-05-18 | JS bundles not searched for embedded secrets or hidden endpoints | `adb9263` |
| 2026-05-18 | **[P0 #1]** Heartbleed false-positive on every patched TLS server (`len > 7` → parse TLS record header, require `content_type==0x18 AND record_length>=32`) | pending commit |
| 2026-05-18 | **[P0 #2]** Cassandra NoSQL Critical on any 1-byte jitter (→ 3-req median baseline + >200B diff + CQL error string required; downgraded to Medium) | pending commit |
| 2026-05-18 | **[P1 #3 partial]** Blind XXE `_test_blind_oob` was silent no-op — now has full developer re-enable guide in docstring; OAST infrastructure still needed | pending commit |
| 2026-05-18 | **[P2 #6 partial]** `KNOWN_VULN_PACKAGES` unrestricted — now gated on `OFFLINE_FALLBACK_ENABLED`, findings tagged `[offline-fallback]`, OSV.dev remains authoritative | pending commit |

---

## How to claim an issue

1. Comment on or open a GitHub issue referencing the section above
   (e.g. "[P0 #1] Heartbleed FP — picking up").
2. Branch from `master`: `git checkout -b fix/heartbleed-fp`.
3. Make the fix. Write the regression test described in the
   "Acceptance criteria" section *before* the fix lands.
4. Open a PR that:
   - Closes the issue.
   - Moves the item from "Open issues" to "Fixed" at the bottom of
     this file in the same commit.
   - Updates the README's "Known limitations" section if the
     fixed-issue list changes the user-visible behaviour.

That's the contract. The audit trail in this file is how we hold the
tool honest over time.
