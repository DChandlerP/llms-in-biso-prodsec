# Policy Sub-Markdown: Logging, CRLF & Error Exposure (`logging-and-errors.md`)

## Policies Covered
- `Leakage of sensitive information in exception message`
- `Possible CRLF injection detected` (Java)
- `Unsanitized user input in logger message` (Java)
- `Leakage of information in logger message` / `standard output stream`
- `Unsanitized user input in format string` (JavaScript, Java)

---

## Core Skeptical Questions (Ask for Every Finding)
Logging and exception-leakage policies are often the **single highest-volume source of low-signal noise** in SAST exports. Before treating a finding as actionable, determine **who can actually see the output**:

### 1. Exposure Surface Classification (Critical Distinction)
Classify where the logged or thrown data goes:
1. **Returned directly in an API response or UI (HIGH RISK):**
   - E.g., `return ResponseEntity.status(500).body(e.getMessage())` or rendering raw stack traces to the client.
   - Attackers can harvest internal SQL queries, hostnames, file paths, library versions, or user data.
2. **Already visible to the user in the browser (LOW / NO NEW EXPOSURE):**
   - E.g., echoing a validation error about a field the user just submitted, or client-side `console.error()` of an HTTP status the browser already received.
3. **Internal logging platforms only (LOWER RISK):**
   - E.g., `logger.info("Processing order {}", orderId)` sent solely to an internal log aggregator (Splunk, Datadog, ELK, CloudWatch) that external users cannot read.
   - **Still check for two real risks:**
     - Does it log **secrets, tokens, passwords, or sensitive PII/SSN**? (If yes → **TRUE POSITIVE**.)
     - Could an attacker inject `\r\n` to forge fake log entries in plain-text logs? (Check structured JSON logging below.)
4. **Tests or CI/CD Pipelines (`test_or_mock` / `ci_pipeline`):**
   - Printing exception messages in unit tests or build scripts is **lower risk than production runtime code** (not zero risk if CI logs are publicly visible or leak secrets, but should not be triaged alongside prod API leaks).

---

## Sub-Category Decision Trees

### 1. Exception Message Leakage
- **FALSE POSITIVE** if:
  - A global exception handler (`@ControllerAdvice` / `ExceptionHandler` / middleware) catches the exception and returns a generic error code/message to the client, while only logging `e.getMessage()` internally.
  - The message is a static developer string (e.g., `throw new IllegalArgumentException("Invalid status")`) containing no sensitive data or stack trace.
  - The code lives in a unit test or local CLI tool.
- **TRUE POSITIVE** if:
  - Raw `e.getMessage()`, `e.toString()`, or `e.printStackTrace()` is written directly to an HTTP response body returned to external callers.

### 2. CRLF Injection & Unsanitized User Input in Logger Messages (Java)
*Why it over-fires:* Scanners flag almost every `logger.info("User {} did X", req.getParam())` in Java controllers.
- **FALSE POSITIVE** if:
  - **Structured JSON logging is enabled:** Check `logback-spring.xml`, `log4j2.xml`, or `application.yml` for JSON encoders (e.g., `LogstashEncoder`, `JsonLayout`, ECS layout). JSON serializers automatically escape `\r` and `\n`, neutralizing CRLF log forging.
  - **Logback/Log4j pattern strips newlines:** E.g., `%replace(%msg){'[\r\n]',''}` or `%encode{%msg}{CRLF}`.
  - **Input is constrained:** The logged variable is a `UUID`, `Integer`, `Long`, `boolean`, or `enum` (cannot contain `\r` or `\n`).
  - **Internal-only log with no secrets:** Even without JSON encoding, if the app only logs to an internal platform and the field isn't used for security audit alerting, downgrade to **Low / Informational** (`monitor_lower_priority`).
- **TRUE POSITIVE** if:
  - Raw user-controlled strings are written to **HTTP response headers** (`response.setHeader(...)`, `Location`, `Set-Cookie`) without newline stripping → **High/Medium HTTP Response Splitting**.
  - Plain-text security/audit logs ingest unsanitized strings containing `\r\n` with no log-framework escaping.

### 3. Format String Issues (JS / Java)
- **FALSE POSITIVE** if:
  - The first argument (format template) is a static literal string and user input is only passed as a data argument (`logger.info("id={}", userId)` or `console.log("id: %s", userId)`).
- **TRUE POSITIVE** if:
  - Untrusted user input is passed directly as the **format template itself** (`String.format(userInput, ...)` or `util.format(userInput)`).
