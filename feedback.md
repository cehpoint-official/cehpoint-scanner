## Branch Overview

The branch has **3 meaningful commits** (GitHub returned 404 because the repo is private — I reviewed locally). All authored by **Aashi Kaur** within a 3-hour window on May 18–19.


## Commit-by-Commit Summary

### 1. `74b4252` — Fixed Time-based SQLi, XSS, IDOR logic
**Good work.** The key improvement is a *baseline-validated boolean SQLi check* — instead of just comparing true vs. false response sizes, it now verifies that the true response matches the baseline (`<50B diff`) while the false response diverges significantly (`>100B diff`). Much more reliable than the naive approach.

> ⚠️ **Issue:** The `50` and `100` byte thresholds are magic numbers. Targets that embed CSRF tokens or timestamps in every response can have 40–60B baseline variance, causing missed findings.

### 2. `377386b` — Fixed WAF Detection, HTTP Session Retry
**Best commit of the branch.** Two major improvements:
- **Full browser UA profiles** — instead of just rotating User-Agent strings, sessions now use correlated secondary headers (`Sec-CH-UA`, `Sec-Fetch-*`, `Accept`) that match the UA. A WAF fingerprinting by header inconsistency would previously catch the scanner.
- **Auto-throttling** — WAF is detected *before any other module runs*. If detected, rate limit is automatically lowered to the WAF's `recommended_rate`.

> ⚠️ **Issue:** WAF detection failure is silently swallowed with `except Exception: pass`. A DNS failure would make the scan proceed at full speed with zero warning.

### 3. `a8fc71a` — Generated PDF, Fix CSRF, DOM-Aware
**Most complex commit.** Three significant additions:
- **CSRF-aware POST testing** — `_test_via_post()` now GETs the page first, scrapes for CSRF tokens (Django/Rails/ASP.NET/Laravel patterns), and includes the token in every POST. This is a real gap fixer — most scanners miss POST-based vulnerabilities because the server rejects the request before evaluating the payload.
- **DOM-aware XSS context verification** — New `_verify_xss_context()` uses BeautifulSoup to check 4 contexts (script block, event handlers, parsed HTML elements, text nodes). This replaces brittle string matching.
- **Report improvement** — Clean "Compliant ✅" banner when no findings are detected; all charts/timeline/AI sections are conditionally hidden.

> ⚠️ **Bug:** `capture_evidence()` has no `try/except` — a timeout or connection error will crash the caller instead of returning gracefully.

> ⚠️ **Issue:** CSRF token extraction only looks at HTML (regex). Modern SPAs also return tokens in `X-CSRF-Token` / `X-XSRF-Token` response headers.
**Top 2 things to fix immediately:**
1. Wrap `capture_evidence()` in `try/except RequestException` — this is a crash risk in production.
2. Add `logger.warning()` in the WAF detection except block — silent failures are debugging nightmares.

The full detailed review (with line-level notes and prioritized action items) is in the artifact above.
