# Policy Sub-Markdown: Logging & Error Exposure (`logging-and-errors.md`)

Applies to: Unsanitized user input in logger messages, CRLF log injection, stack trace / error exposure.

## Triage Checklist
1. **Production vs. Non-Production**:
   - Confirm whether this code is in production runtime, CI/CD pipelines, or tests (pipelines/tests are lower risk than prod, not zero risk).
2. **Where Does the Output Go?**
   - **Returned in an API response or UI**: High priority — attackers or users can directly observe internal errors, stack traces, or injected content.
   - **Already visible in the browser**: Check if the data is already client-controlled or intentionally displayed in the browser session.
   - **Internal logging platforms only**: Lower risk if it never leaves internal log aggregators (still check for CRLF log forging or accidental secrets/PII in logs).
3. **Mitigations**:
   - Check for structured logging (JSON log encoders), newline stripping/encoding, or global exception handlers that sanitize API responses.
