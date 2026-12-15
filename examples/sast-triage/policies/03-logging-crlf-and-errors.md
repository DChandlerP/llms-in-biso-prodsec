# Playbook 03: Logging, CRLF & Error/Information Exposure (`03-logging-crlf-and-errors.md`)

## Exact Policies Routed Here
- `Leakage of sensitive information in exception message` / `Leakage of sensitive data in exception message`
- `Possible CRLF injection detected` (Java)
- `Unsanitized user input in logger message` (Java)
- `Leakage of information in logger message` / `Leakage of sensitive information to standard output stream`
- `Unsanitized user input in format string` / `Unsanitized user input in format string detected` (JavaScript, Java)
- `Leakage of sensitive data in HTTP request` / `Leakage of sensitive data in dynamic file generation`
- `Leakage of sensitive information with 'phpinfo' function`
- `Usage of Flask debug mode` (Python)
- `Permissive screenshot option set` (Kotlin)

---

## Why Static Analyzers Over-Fire Here
Logging and exception-leakage rules routinely account for **hundreds to thousands of low-signal alerts** in enterprise exports:
1. Scanners treat every `logger.info("...", userInput)` or `catch (Exception e) { log.error(e.getMessage()); }` identically without distinguishing **API responses returned to attackers** from **internal-only log platforms**.
2. Scanners ignore **structured JSON logging** (`logback-spring.xml` / `log4j2.xml` with `LogstashEncoder` or `JsonLayout`), which escapes `\r` and `\n` automatically and defeats CRLF log forging.
3. Scanners fire heavily inside **unit tests (`*Test.java`)**, **CI build scripts**, and **local CLI utilities** where printing exceptions is normal and lower risk than production APIs.

---

## Mandatory Repo Checks Before Judging
1. **Trace where the message goes (The 4-Tier Exposure Matrix below):** Does the exception or log ever leave the server in an HTTP response, or does it stay exclusively inside internal logging infrastructure?
2. **Inspect Java logging configuration:** Search the repo for `logback*.xml`, `log4j2*.xml`, `application*.yml`/`properties`:
   - Look for `LogstashEncoder`, `LoggingEventCompositeJsonEncoder`, `JsonLayout`, `EcsLayout`, or `%replace(%msg){'[\r\n]',''}` / `%encode{%msg}{CRLF}`.
3. **Inspect global exception handlers:** Search for `@ControllerAdvice`, `@RestControllerAdvice`, `@ExceptionHandler`, ASP.NET `UseExceptionHandler`, Express error middleware `(err, req, res, next)`, and Spring Boot `server.error.include-message` / `include-stacktrace`.
4. **Check if the logged/thrown fields contain actual secrets or PII:** Look for passwords, Bearer/JWT tokens, API keys, SSNs, credit cards, or full auth headers.

---

## The 4-Tier Exposure Matrix (Use for Every Logging / Error Finding)

| Exposure Tier | Where Does the Data Go? | Default Verdict / Calibration |
| :--- | :--- | :--- |
| **Tier 1: Returned in API Response or UI** | Raw `e.getMessage()`, stack trace, SQL error, or unsanitized CRLF header sent back to the HTTP client. | **TRUE_POSITIVE** (High/Medium) — leaks internals or enables HTTP header/response splitting. |
| **Tier 2: Already Visible in Browser** | Client-side `console.error()` of an HTTP status already received by the browser, or echoing back a field-validation error about input the user just typed. | **FALSE_POSITIVE** or **Info** — discloses nothing the user doesn't already possess (unless it leaks a *different* user's data or internal stack trace). |
| **Tier 3: Internal Logging Platform Only** | Sent exclusively to internal Splunk / Datadog / ELK / CloudWatch via SLF4J/Log4j/Winston/Python `logging`. | **MITIGATED_BY_FRAMEWORK_OR_INFRA** if JSON-encoded or safe type (`UUID`/`int`/`enum`); **accept_risk_or_monitor (Low/Info)** if plain-text with no secrets/PII; **TRUE_POSITIVE** ONLY if it logs secrets/tokens/PII or is a plain-text security audit log vulnerable to CRLF forging. |
| **Tier 4: Tests or CI/CD Pipelines** | Unit tests, mocks, local dev tools, or CI scripts (`ci_pipeline` / `test_or_mock`). | **LOWER_RISK_NON_PROD** (not zero risk — still escalate if CI logs print real credentials/tokens or run on public repos). |

---

## Per-Category Decision Trees & Code Patterns

### 1. Exception Message Leakage
- **FALSE POSITIVE / MITIGATED** when:
  - Exception message is a **static string literal** (`throw new BadRequestException("Invalid order status")`) with zero sensitive internal details.
  - A verified `@ControllerAdvice` / `@ExceptionHandler` catches the exception and returns a sanitized error payload (`{"error": "Internal Server Error", "traceId": "..."}`) while `e.getMessage()` goes strictly to internal logs.
  - Spring Boot `application.yml` does **not** set `server.error.include-stacktrace: always` or `server.error.include-message: always` in prod profiles.
- **TRUE POSITIVE** when:
  - Controller or catch block returns `e.getMessage()`, `e.toString()`, or stack trace directly in the HTTP response body:
    ```java
    // TRUE POSITIVE: Raw exception message (could contain SQL, hostnames, paths) returned to API caller
    catch (SQLException e) {
        return ResponseEntity.status(500).body("DB Error: " + e.getMessage());
    }
    ```

### 2. CRLF Injection & Unsanitized User Input in Logger Messages (Java)
**CRITICAL DISTINCTION:** Separate **HTTP Header CRLF** (serious) from **Log Line CRLF** (often mitigated or low risk)!

- **HTTP Header CRLF (`response.setHeader(...)`, `addHeader`, `sendRedirect`):**
  - **TRUE POSITIVE** if unvalidated user input containing `\r\n` reaches an HTTP header setter on a legacy container/API that doesn't reject CR/LF characters. *(Note: Modern Tomcat/Jetty/Undertow/Spring reject CR/LF in header values by throwing `IllegalArgumentException` — check framework version and call site.)*
- **Logger CRLF / Unsanitized Logger Message:**
  - **MITIGATED_BY_FRAMEWORK_OR_INFRA** if:
    - Repo logging config uses **JSON structured logging** (`LogstashEncoder`, `JsonLayout`, `EcsLayout`, Spring Boot 3.4+ `logging.structured.format.console=ecs|logstash`). JSON string serialization escapes `\r` (`\\r`) and `\n` (`\\n`), preventing forged log lines.
    - Logback/Log4j pattern explicitly encodes or strips newlines (`%replace(%msg){'[\r\n]',''}` or `%encode{%msg}{CRLF}`).
  - **FALSE POSITIVE** if:
    - Logged variable is a `UUID`, `Integer`, `Long`, `BigDecimal`, `boolean`, or `enum` — none of these can contain `\r` or `\n`.
    - Logged value comes from internal constants, DB-generated IDs, or server config — not user input.
  - **LOWER PRIORITY (`accept_risk_or_monitor`, Low/Info)** if:
    - Plain-text internal logs only (never returned in API response), no secrets/PII logged, and not parsed by automated plain-text security alerting. Recommend switching to structured JSON logging as a systemic platform improvement (`tune_sast_policy_rule`).

### 3. Format Strings (JavaScript / Java)
- **FALSE POSITIVE** when the first argument (format string) is a **compile-time literal** and user input is passed strictly as a positional data argument:
  ```java
  // FALSE POSITIVE: Static format template; userId is data, not format string
  logger.info("Lookup failed for user {}", userId);
  String.format("Invalid code: %s", userCode);
  ```
- **TRUE POSITIVE** when untrusted input is passed as the **format template itself** (`String.format(userInput, arg)` or `console.log(userInput, extraArg)` where `%s`/`%n` specifiers can be injected).

### 4. Flask Debug Mode, `phpinfo()`, Sensitive Data in HTTP Requests / Files & Kotlin Screenshot
- **Flask Debug Mode (`app.run(debug=True)`):**
  - **TRUE POSITIVE (Critical/High)** if enabled in production code (Werkzeug debugger exposes an interactive Python RCE console!).
  - **LOWER_RISK_NON_PROD / FALSE POSITIVE** if guarded behind `if __name__ == "__main__":` strictly for local dev while production runs via Gunicorn/uWSGI (`wsgi.py`), OR explicitly gated by `os.getenv("FLASK_ENV") == "local"`.
- **`phpinfo()`:** **TRUE POSITIVE** if reachable in any web-accessible route (exposes env vars, secrets, paths, PHP config). **LOWER_RISK_NON_PROD** only in local dev scripts excluded from deployment.
- **Sensitive data in HTTP GET query params (`Leakage of sensitive data in HTTP request`):** **TRUE POSITIVE** if passwords, API keys, tokens, or SSNs are placed in URL query strings (logged by proxies, load balancers, browser history, and `Referer` headers).
- **Kotlin `Permissive screenshot option set`:** Check whether the mobile screen displays sensitive PII/auth/financial data (flag `TRUE_POSITIVE` to add `FLAG_SECURE`) vs. public marketing/catalog content (`accept_risk_or_monitor`).
