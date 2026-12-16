# Multi-Partite SAST Triage Prompt System

A production-grade, vendor-neutral example of a **multi-partite SAST triage prompt library and deterministic router**, designed to triage real-world SAST CSV exports (`3,910+` open findings across `117` distinct scanner policies spanning Java, JavaScript/TypeScript, Python, C#, C/C++, Kotlin, Go, and VB.NET).

---

## How the LLM Knows Which Sub-Prompt to Load

A common failure mode when splitting prompts across multiple markdown files is leaving the model guessing which sub-file applies. This system solves routing in **both** agentic and programmatic workflows:

1. **Agentic / IDE / CLI Mode (Repo-Aware LLM):**
   - [`triage-master.md`](./triage-master.md) contains **Step 0: Mandatory Policy-to-Playbook Routing**, an explicit routing table mapping every CSV `Policy` pattern to its exact `policies/01-*.md`..`policies/07-*.md` file.
   - The LLM is required to read the matched playbook(s) *before* inspecting code and record them in `"playbooks_loaded"` inside the JSON output (so you can audit that the right playbook was actually used).
2. **Programmatic / Batch Python Mode ([`build_prompt.py`](./build_prompt.py) + [`policy_routing.json`](./policy_routing.json)):**
   - Instead of relying on the LLM to pick files in bulk API runs, `build_prompt.py` deterministically resolves `row['Policy']` against `policy_routing.json`, computes a fast local filename scope hint (`prod_runtime` vs. `ci_pipeline` vs. `test_or_mock`), and injects the exact matched `policies/*.md` file(s) directly into `triage-master.md`.

```bash
# 1. Verify 100% routing coverage against your own SAST CSV export (prints no repo names)
python3 build_prompt.py --validate-csv /path/to/sast-export.csv

# 2. Assemble a complete, ready-to-send prompt for row 1 of your CSV + source file
python3 build_prompt.py --csv /path/to/sast-export.csv --row 1 --code-file /path/to/File.java
```

---

## File Structure & Playbook Index

| File | Purpose |
| :--- | :--- |
| [`triage-master.md`](./triage-master.md) | Master orchestrator: Principal AppSec persona, anti-hallucination rules, **Step 0 Policy Routing Table**, 5-tier code-scope rubric (`prod_runtime`, `ci_pipeline`, `dev_cli_or_tool`, `test_or_mock`, `dead_or_unreachable`), source-to-sink tracing protocol, and strict 16-field JSON output schema |
| [`policy_routing.json`](./policy_routing.json) | Machine-readable regex routing map covering all 117 policy patterns + pre-LLM filename scope heuristics |
| [`build_prompt.py`](./build_prompt.py) | Zero-dependency Python CLI to validate CSV routing coverage and assemble combined prompts |
| [`filename_wordcloud.py`](./filename_wordcloud.py) | Splits camelCase/snake_case/path separators, lemmatizes tokens (spaCy or built-in fallback), prints an ordered frequency table, and optionally generates a PNG word cloud |
| [`policies/01-injection-and-dataflow.md`](./policies/01-injection-and-dataflow.md) | Mixed trusted/untrusted Java structures, SQLi/NoSQLi, File Path / Zip Slip / FileUpload, OS Command, ReDoS, XXE, XPath, Open Redirect, SSRF, Deserialization, `eval` |
| [`policies/02-xss-and-client-dom.md`](./policies/02-xss-and-client-dom.md) | DOM XSS, React `dangerouslySetInnerHTML`, Angular `DomSanitizer`/XSSi, JSON vs. HTML HTTP response XSS, manual HTML sanitization traps, `postMessage` origin checks |
| [`policies/03-logging-crlf-and-errors.md`](./policies/03-logging-crlf-and-errors.md) | 4-tier exposure matrix (API response vs. already visible in browser vs. internal log platforms vs. CI/tests), structured JSON logging vs. CRLF, `@ControllerAdvice`, format strings, Flask debug, `phpinfo` |
| [`policies/04-crypto-random-and-hashing.md`](./policies/04-crypto-random-and-hashing.md) | Sink-by-sink trees for `Math.random`/`Random`/`random`, `MD5`/`MDx`/`SHA-1`/`CRC32`/`Adler-32` (caching/ETags vs. security), ECB/CBC/DES, gateway-verified JWTs, Trojan Source Bidirectional Unicode vs. RTL i18n |
| [`policies/05-timing-auth-cookies-and-headers.md`](./policies/05-timing-auth-cookies-and-headers.md) | `Observable Timing Discrepancy` (secret vs. non-secret comparisons), auth vs. UI/CSRF cookies, stateless C# Bearer JWT APIs vs. cookie CSRF, gateway-injected Helmet/CORS |
| [`policies/06-transport-tls-and-network.md`](./policies/06-transport-tls-and-network.md) | Disabled TLS/SSL cert & hostname verification, raw Java `SSLSocket`, HTTP/WebSocket behind TLS-terminating Ingress/mTLS, XML namespace URI false positives, SMTP/FTP, Go `serve` |
| [`policies/07-c-cpp-memory-and-legacy.md`](./policies/07-c-cpp-memory-and-legacy.md) | Deprecated `signal()` API, overlapping `sprintf`/`snprintf` buffers, integer overflow/wraparound, non-heap `free()` |
