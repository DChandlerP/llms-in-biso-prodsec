# Policy Sub-Markdown: Logging & Error Exposure (`logging-and-errors.md`)

Applies to:
- `Leakage of sensitive information in exception message`
- `Unsanitized user input in logger message`
- `Possible CRLF injection detected`
- `Leakage of information in logger message` / `standard output stream`

## Triage Checklist
1. **Production vs. Non-Production**:
   - Confirm whether this code is in production runtime, CI/CD pipelines, or tests/mocks (pipelines and tests are lower risk than prod, not zero risk).
2. **Where Does the Output Go?**
   - **Returned in an API response or UI**: High priority — attackers or users can directly observe internal exception details, stack traces, or injected content.
   - **Already visible in the browser**: Check if the surfaced value is something the user already sees or controls in the browser session.
   - **Internal logging platforms only**: Lower risk if it never leaves internal log aggregators (still check for CRLF log forging or accidental secrets/PII in logs).
3. **Mitigations**:
   - Check for structured logging (JSON log encoders that escape newlines), newline stripping, or global exception handlers (`@ControllerAdvice`) that scrub error responses before returning them to clients.
