# Policy Sub-Markdown: Input Sanitization & Injection (`input-sanitization.md`)

## Policies Covered
- `Usage of trusted and untrusted data inside the same data structure` (Java)
- `Unsanitized user input in dynamic HTML insertion (XSS)` / `HTTP response (XSS)` / `raw HTML strings` / `output stream` / `React inner HTML method` / `Angular DOM manipulation` / `Angular DomSanitizer bypass` / `Angular XSSi` / `Usage of manual HTML sanitization` (JavaScript, Java, C#, Kotlin, Go, Python)
- `Unsanitized dynamic input in file path` / `file system operation` / `file path resolution` / `FileUpload filename` (Python, JavaScript, C#, Java, VB.NET)
- `Unsanitized input in SQL query` / `external input in SQL query` (Java, Java: Spring, C#, Python)
- `Unsanitized user input in OS command` / `dynamic input in OS command` (Python, C#, JavaScript, VB.NET)
- `Unsanitized dynamic input in regular expression` (JavaScript)
- `Unsanitized user input in XML External Entity (XXE)` / `XPath` / `Vulnerable XML libraries` (C#, Python)
- `Unsanitized user input in redirect` / `HTTP request (SSRF)` / `deserialization method` / `code generation` (C#, Java, JavaScript, Go, Python)

---

## Core Skeptical Questions (Ask for Every Finding)
1. **Is the input actually user-controlled?**
   Trace the variable backward. Static scanners frequently flag values coming from environment variables, build configs, internal database tables, or hardcoded arrays as "user input."
2. **Was sanitization or validation already performed upstream?**
   Check calling controllers, Spring `@Valid` DTO annotations, `@Pattern` regexes, custom `Sanitizer`/`Validator` utility classes, or framework middleware executed earlier in the request lifecycle.
3. **Is the input constrained to an `enum` or strict allowlist?**
   If a user can only pick from a fixed `enum`, `switch`/`case` mapping, or hardcoded allowlist (e.g., `SortOrder.ASC | DESC`, `ReportType.PDF | CSV`), arbitrary injection is impossible even if the value is concatenated into a string.

---

## Sub-Category Decision Trees

### 1. Mixed Trusted & Untrusted Data in Same Structure (Java)
*Why it over-fires:* Scanners flag any `Map`, `DTO`, `Session`, or `Model` that holds both server-generated fields (e.g., `userId`, `role`) and user-supplied fields (e.g., `displayName`, `searchQuery`).
- **FALSE POSITIVE** if:
  - The object is a standard API response DTO or view model simply serialized to JSON, and no downstream consumer mistakes the user field for a trusted security attribute.
  - The untrusted field is bound to a strongly typed field (`enum`, `Integer`, `UUID`, `LocalDate`).
- **TRUE POSITIVE** if:
  - User-supplied keys/values can overwrite trusted keys in the same `Map` (mass assignment / parameter pollution), or downstream auth/SQL logic trusts the entire structure as server-validated.

### 2. XSS / Dynamic HTML / HTTP Response (JS, Java, C#, Kotlin, Go)
- **FALSE POSITIVE** if:
  - **JSON API response:** The endpoint returns `application/json` (e.g., Spring `@RestController`, `ResponseEntity.ok(...)`) rather than `text/html`, so browsers will not execute HTML/JS.
  - **Already sanitized upstream:** Input passes through DOMPurify, OWASP Java Encoder, `HtmlUtils.htmlEscape()`, or framework auto-escaping before insertion.
  - **Not user-controlled:** HTML/SVG comes from static build assets, CMS templates controlled solely by engineering, or hardcoded constants.
- **TRUE POSITIVE** if:
  - Unescaped external input flows into `innerHTML`, `dangerouslySetInnerHTML`, `bypassSecurityTrustHtml()`, or a `text/html` HTTP response body.

### 3. File Path / File System Operations (Python, JS, C#, Java)
- **FALSE POSITIVE** if:
  - **Path canonicalization guard exists:** Code resolves the canonical path (`Path.resolve()` / `os.path.realpath()` / `Path.normalize()`) and verifies it starts with the expected base directory (`resolved.startsWith(baseDir)`).
  - **Allowlist / enum / UUID filename:** The filename is mapped via an `enum`/dict or generated server-side (e.g., `UUID.randomUUID()`), never using raw user path segments.
  - **CLI / build / pipeline script:** Path comes from local developer CLI args or CI config (mark `ci_pipeline` / lower risk unless untrusted PR input flows into it).
- **TRUE POSITIVE** if:
  - Raw user input (or `FileUpload` original filename) is joined directly into `open()`, `fs.readFile()`, `Paths.get()`, or `File.ReadAllText()` without stripping `../` or verifying base-directory containment.

### 4. SQL Injection (Java / Spring, C#, Python)
- **FALSE POSITIVE** if:
  - Dynamic string concatenation only appends a hardcoded `enum`/allowlist (e.g., `ORDER BY` column name validated against a fixed `Set<String>`), while all user values use bound parameters (`?`, `:param`, `@Param`).
  - Query string is assembled entirely from internal constants with zero external input.
- **TRUE POSITIVE** if:
  - External user input is interpolated or concatenated directly into SQL (`"SELECT ... WHERE id = " + userId` or f-string) and executed via `Statement`, `JdbcTemplate`, `SqlCommand`, or `cursor.execute()`.

### 5. OS Command Injection (Python, C#, JS)
- **FALSE POSITIVE** if:
  - `subprocess.run([cmd, arg], shell=False)` is used with a fixed executable and arguments come from internal constants/enums (not untrusted user input).
  - Runs only in a local developer/CI script with no untrusted external inputs (classify as `ci_pipeline`, lower risk than prod).
- **TRUE POSITIVE** if:
  - Untrusted input reaches `shell=True`, `os.system()`, `child_process.exec()`, or `Process.Start("cmd.exe", ...)` without strict allowlisting.

### 6. Dynamic Regular Expressions / ReDoS (JavaScript)
- **FALSE POSITIVE** if:
  - The regex pattern is built from hardcoded strings, static config, or escaped with a regex-escape helper before `new RegExp(...)`.
  - Runs only on small, bounded client-side UI filter strings where no server-side event-loop denial of service can occur.
- **TRUE POSITIVE** if:
  - Unescaped external user input is passed directly to `new RegExp(userInput)` on a Node.js server (enabling catastrophic backtracking / CPU DoS).

### 7. XXE, XPath, Open Redirect, SSRF, Deserialization
- **XXE (C# / Python):** Check if `DtdProcessing.Prohibit` / `XmlResolver = null` (.NET 4.5.2+ defaults are often already safe!) or `defusedxml` is used. Flag **FALSE POSITIVE** if XML is static/internal or external entities are disabled.
- **Open Redirect:** Flag **FALSE POSITIVE** if redirect URL is validated as a relative path (`startsWith("/") && !startsWith("//")`) or checked against an allowlist of trusted hostnames.
- **SSRF:** Flag **FALSE POSITIVE** if the host/base URL is hardcoded from config and user input only controls a validated path segment or query parameter (check for `@` or `../` host/path confusion).
- **Deserialization:** Flag **TRUE POSITIVE** if untrusted bytes reach `BinaryFormatter`, `ObjectInputStream`, `pickle.loads`, or `yaml.load` (without `SafeLoader`).
