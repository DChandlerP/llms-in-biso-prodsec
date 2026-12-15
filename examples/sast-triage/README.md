# Multi-Partite SAST Triage Prompt System

A vendor-neutral example of a **multi-partite markdown triage architecture** designed for triaging large SAST CSV exports (modeled after a real-world export of **3,910 open findings across 97 policies** spanning Java, JavaScript, Python, C#, C/C++, Kotlin, Go, and VB.NET).

## Why Multi-Partite Markdown?
A single giant prompt trying to cover 97 SAST rules wastes input tokens on irrelevant instructions and degrades reasoning accuracy. Splitting the prompt into:
1. **One shared master file ([`triage-master.md`](./triage-master.md))** — enforces the skeptical AppSec mindset, production vs. pipeline vs. test scope classification, source-to-sink tracing, and a strict JSON output schema.
2. **Category-specific sub-markdowns (`policies/*.md`)** — injects deep, rule-specific false-positive decision trees and code examples only for the policy being triaged.

```python
# Conceptual prompt assembly from a SAST CSV export row
master = Path("triage-master.md").read_text()
subprompt = Path(f"policies/{map_policy_to_file(row['Policy'])}").read_text()
final_prompt = master.replace("{{APPEND_SUB_MARKDOWN_HERE}}", subprompt)
```

## Policy-to-Sub-Markdown Mapping

| Sub-Markdown | Policy Families Covered | Why Static Scanners Over-Fire Here |
| :--- | :--- | :--- |
| [`policies/input-sanitization.md`](./policies/input-sanitization.md) | Mixed trusted/untrusted data structures, XSS (DOM/React/Angular/HTTP response), File Path & FS ops, SQLi (Java/Spring/C#/Python), OS Commands, Dynamic Regex (ReDoS), XXE, XPath, Open Redirect, SSRF, Deserialization | Misses upstream validation helpers, `enum`/allowlist constraints, internal-only inputs, path canonicalization, and JSON-only API responses |
| [`policies/logging-and-errors.md`](./policies/logging-and-errors.md) | Exception message leakage, CRLF injection, unsanitized logger input, format strings, stdout leakage | Doesn't distinguish API/browser exposure from internal-only logging platforms, structured JSON log encoders, or CI/test code |
| [`policies/weak-random-and-crypto.md`](./policies/weak-random-and-crypto.md) | Insufficient random / weak PRNG (`Math.random`, `java.util.Random`, Python `random`), Weak Hashing (`MD5`/`SHA-1`), ECB/CBC/DES, missing JWT signature verification, Bidirectional Unicode | Flags non-security uses (retry jitter, UI ordering, file-change cache keys/ETags, legitimate RTL i18n text) as high-risk crypto bugs |
| [`policies/timing-and-transport.md`](./policies/timing-and-transport.md) | Observable Timing Discrepancy (JS/Java), Missing `HttpOnly`/`Secure` cookies, Missing C# anti-forgery tokens, Missing Helmet / CORS, Missing TLS/SSL validation, Insecure HTTP/SMTP/WebSocket | Flags `===`/`.equals()` on non-secret IDs, UI preference cookies, stateless JWT APIs (no CSRF), gateway-managed headers, and dev/test TLS configs |
| [`policies/c-cpp-memory-and-legacy.md`](./policies/c-cpp-memory-and-legacy.md) | Deprecated `signal()` API, overlapping `sprintf`/`snprintf` buffers, integer overflow/wraparound, `free()` on non-heap memory | Flags benign `SIGTERM`/`SIGINT` shutdown handlers or non-aliasing buffers without verifying pointer overlap |
