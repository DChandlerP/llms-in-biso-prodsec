# Multi-Partite SAST Triage Examples

A vendor-neutral example of a multi-partite SAST triage prompt system built around a real-world SAST CSV export (`3,910` open findings across `97` policies in Java, JavaScript, Python, C#, C/C++, Kotlin, Go, and VB.NET).

## How It Works
1. **Master Prompt ([`triage-master.md`](./triage-master.md))**: Sets shared rules for every finding — checking whether the code is production runtime vs. CI/CD pipelines vs. tests/mocks, tracing callers, checking framework defaults, and enforcing a strict JSON output schema.
2. **Policy Sub-Markdowns (`policies/*.md`)**: Dynamically appended based on the finding's `Policy` column:

| Sub-Markdown | Example Policies Covered | Key Triage Questions |
| :--- | :--- | :--- |
| [`input-sanitization.md`](./policies/input-sanitization.md) | Trusted/untrusted data in same structure, XSS, SQLi (Java/Spring), File Path (Python/JS/C#), OS Command (Python), ReDoS (JS) | Is input user-controlled? Is it sanitized upstream? Is it constrained by an `enum` / allowlist? |
| [`logging-and-errors.md`](./policies/logging-and-errors.md) | Exception message leakage, unsanitized logger input, CRLF log injection | Returned in API response? Already visible in browser? Or internal logging platform only? |
| [`weak-random-and-crypto.md`](./policies/weak-random-and-crypto.md) | Insufficient random value, weak PRNG, weak hash (`MD5`/`SHA-1`) | Security token/password/signature vs. retry jitter, UI ordering, or file-change cache key? |
| [`timing-and-transport.md`](./policies/timing-and-transport.md) | Observable Timing Discrepancy (JS/Java), HttpOnly/Secure cookies, CSRF anti-forgery, Helmet, TLS/SSL validation | Comparing secrets vs. non-secret IDs? Handled upstream by API gateway, ingress, or framework defaults? |
