# Playbook 01: Injection, Dataflow & Input Sanitization (`01-injection-and-dataflow.md`)

## Exact Policies Routed Here
- `Usage of trusted and untrusted data inside the same data structure` (Java)
- `Unsanitized input in SQL query` / `Unsanitized external input in SQL query` / `Unsanitized input in NoSQL query` (Java, Java: Spring, C#, Python)
- `Unsanitized dynamic input in file path` / `Unsanitized user input in file path` / `file system operation` / `file path resolution` / `FileUpload filename` / `Missing protection against 'Zip Slip' path traversal` (Python, JS, C#, Java, VB.NET)
- `Unsanitized user input in OS command` / `Unsanitized dynamic input in OS command` (Python, C#, JS, VB.NET)
- `Unsanitized dynamic input in regular expression` (JavaScript)
- `Unsanitized user input in XML External Entity` / `Usage of vulnerable XML libraries` / `Unsanitized user input in XPath` (C#, Python)
- `Unsanitized user input in redirect` / `Unsanitized user input in HTTP request (SSRF)` (C#, Java, JS/Express, Go)
- `Unsanitized user input in deserialization method` / `'eval' type function` / `external input in code generation` (C#, Python)

---

## Why Static Analyzers Over-Fire Here
1. **Lost interprocedural taint:** Scanners rarely trace through custom validator helpers, Spring `@Valid` DTO constraints, `enum` parsers, or allowlist lookups located in a caller or separate filter.
2. **Closed value domains:** When a user can only select from an `enum`, `switch`/`case`, or fixed `Map`/`Set` allowlist, concatenating that value into a query, path, or structure is safe — yet syntax-based rules still fire.
3. **Internal-only / non-user inputs:** Many flagged Python/JS scripts read paths or commands from local CLI arguments, CI environment variables, or hardcoded config files — not external HTTP users.
4. **Over-broad Java "mixed data structure" rules:** Placing a server-owned field (`tenantId`) and a user-supplied field (`filterName`) into the same `Map`, `DTO`, or `HttpSession` triggers alerts even when the object is merely serialized as a JSON response.

---

## Mandatory Repo Checks Before Judging
1. **Locate the caller/entry point:** Search for all callers of the flagged method. Is the parameter bound from `@RequestParam`, `@RequestBody`, `@PathVariable`, `req.query`, `req.body`, `[FromQuery]`, or from internal config / DB / constants?
2. **Inspect the parameter's exact type:** Is it an `enum`, `int`/`long`, `UUID`, `boolean`, or a validated DTO with `@Pattern` / `@Valid` / Zod / Pydantic constraints?
3. **Inspect upstream filters/interceptors:** Check `OncePerRequestFilter`, `@InitBinder`, `@ControllerAdvice`, Express middleware, or ASP.NET action filters.

---

## Per-Category Decision Trees & Code Patterns

### 1. Mixed Trusted & Untrusted Data in Same Structure (Java)
*Often the highest-volume Java rule. Be highly skeptical.*

- **FALSE POSITIVE** when:
  - It is a standard response DTO / view model serialized to JSON and never treated as a trusted security context downstream.
  - The untrusted value is constrained to a primitive/safe type (`enum`, `UUID`, `Integer`, `LocalDate`) or validated before insertion.
  - The `Map`/`Model` keys are hardcoded literals (e.g., `map.put("userFilter", req.getFilter())`), so the user cannot overwrite trusted keys like `"role"` or `"tenantId"`.
- **TRUE POSITIVE** when:
  - **Key-collision / mass assignment:** User controls *both keys and values* merged into a map holding server-trusted keys (`sessionMap.putAll(userSuppliedMap)`), allowing overwrite of `isAdmin`, `accountId`, or `tenantId`.
  - **Trust-boundary confusion:** Downstream authorization or SQL builder assumes every entry in the structure is server-trusted.

```java
// FALSE POSITIVE: Hardcoded keys, safe response DTO, no downstream trust confusion
Map<String, Object> response = new HashMap<>();
response.put("tenantId", authContext.getTenantId());      // trusted
response.put("searchTerm", request.getSearchTerm());      // untrusted, only echoed in JSON
return ResponseEntity.ok(response);

// TRUE POSITIVE: User-controlled map keys can overwrite trusted fields (mass assignment)
Map<String, Object> attrs = new HashMap<>();
attrs.put("role", "USER");
attrs.putAll(request.getMetadata()); // Attacker sends {"role": "ADMIN"}
```

---

### 2. SQL & NoSQL Injection (Java, Spring, C#, Python)

- **FALSE POSITIVE** when:
  - All data values use bound parameters (`?`, `:name`, `@Param`, `%s` passed as `cursor.execute(sql, (val,))`), and any string concatenation comes strictly from an **`enum` or hardcoded allowlist**:
    ```java
    // FALSE POSITIVE: Sort column mapped through a closed enum/allowlist
    public enum SortCol { CREATED_AT("created_at"), NAME("name"); ... }
    String sql = "SELECT * FROM items WHERE org_id = ? ORDER BY " + sortCol.getColumn();
    jdbcTemplate.query(sql, rowMapper, orgId);
    ```
  - The query is built exclusively from internal constants with zero external input.
- **TRUE POSITIVE** when:
  - External input is concatenated or f-string interpolated into SQL/NoSQL before execution (`"SELECT ... " + userId`, `f"SELECT ... {user_id}"`, MongoDB `$where` / unvalidated dict passed directly into `find(req.body)` allowing `{"$ne": null}` operator injection).
- **SUBTLE TRAP:** `String.format("SELECT * FROM t WHERE id = '%s'", id)` or Python `cursor.execute(f"... {val}")` is **NOT** parameterized! Likewise, Spring `@Query` with `SpEL` or native SQL concatenation using `${...}` instead of `#{...}` / `:param` is exploitable.

---

### 3. File Path Traversal, File System Ops & Zip Slip (Python, JS, C#, Java)

- **FALSE POSITIVE** when:
  - **Verified canonical containment guard** with a **trailing path separator** (or `Path.startsWith(Path)` object comparison):
    ```java
    // FALSE POSITIVE: Proper canonical path containment (Path.startsWith checks path segments)
    Path base = Paths.get("/srv/exports").toAbsolutePath().normalize();
    Path target = base.resolve(userFile).normalize();
    if (!target.startsWith(base)) throw new SecurityException("Path traversal");
    ```
    ```python
    # FALSE POSITIVE: os.path.commonpath verifies true directory containment
    base = os.path.realpath("/srv/exports")
    target = os.path.realpath(os.path.join(base, user_file))
    if os.path.commonpath([base, target]) != base:
        raise ValueError("Invalid path")
    ```
  - **Closed `enum` / dictionary mapping:** `ALLOWED_TEMPLATES = {"invoice": "inv.html", "receipt": "rcpt.html"}` and `path = ALLOWED_TEMPLATES[user_choice]`.
  - **Server-generated filename:** Uploaded file is saved under `UUID.randomUUID() + ".pdf"`, ignoring `MultipartFile.getOriginalFilename()`.
- **LOWER RISK (`ci_pipeline` / `dev_cli_or_tool`)** when:
  - Python/JS build or migration script reads a local path passed via `argparse` / `sys.argv` in a developer CLI or CI job with no untrusted external input. Still verify PR/branch metadata does not flow into it.
- **SUBTLE TRAPS (STILL TRUE POSITIVE!):**
  - **Prefix-bypass bug:** `targetStr.startsWith("/srv/exports")` (String comparison without trailing `/`) allows `/srv/exports-secrets/key.pem`!
  - **Strip-once bug:** `filename.replace("../", "")` is bypassed by `....//`.
  - **Zip Slip:** Extracting zip/tar entries (`entry.getName()`) without validating canonical containment before creating files.

---

### 4. OS Command Injection (Python, C#, JS, VB.NET)

- **FALSE POSITIVE** when:
  - `subprocess.run(["/usr/bin/tool", "--id", validated_id], shell=False)` (list args, `shell=False`) AND `validated_id` is constrained to safe format (e.g., `^[a-zA-Z0-9_-]+$` — watch out for **argument injection** like `--output=/etc/cron` if a user can start the arg with `-`!).
  - Fixed command + hardcoded args with zero external input.
- **TRUE POSITIVE** when:
  - Any untrusted input reaches `shell=True`, `os.system()`, `os.popen()`, `child_process.exec()`, or `Process.Start("cmd.exe", "/c " + input)`.
  - Even with `shell=False`, untrusted input starting with `-` passed to tools like `git`, `tar`, `curl`, `find`, or `rsync` without `--` option terminator enables **argument injection**.

---

### 5. Dynamic Regular Expressions / ReDoS (JavaScript)

- **FALSE POSITIVE** when:
  - Input is escaped via `escapeRegExp(str)` (`str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')`) before `new RegExp(...)`.
  - Pattern is built exclusively from hardcoded constants / static config.
  - Runs strictly in client-side browser code on short local search strings (cannot DoS a shared server event loop — downgrade to `FALSE_POSITIVE` or `Info`).
- **TRUE POSITIVE** when:
  - Unescaped external user input reaches `new RegExp(userInput)` in a **Node.js backend** route/middleware, allowing an attacker to supply catastrophic backtracking payloads (e.g., `(a+)+$`) and freeze the single-threaded event loop.

---

### 6. XXE, XPath, Open Redirect, SSRF, Deserialization & Eval

| Sub-Rule | FALSE POSITIVE / Mitigated Proof | TRUE POSITIVE Trigger |
| :--- | :--- | :--- |
| **XXE (C# / Python)** | **.NET 4.5.2+:** `XmlDocument`/`XmlReader` have `XmlResolver = null` and `DtdProcessing.Prohibit` by default — verify code did **not** re-enable `DtdProcessing.Parse` + `new XmlUrlResolver()`. **Python:** Uses `defusedxml` or `lxml` with `resolve_entities=False, no_network=True`, or parses static internal XML. | External XML parsed with `DtdProcessing.Parse` + non-null `XmlResolver`, or Python stdlib `xml.etree`/`xml.sax` / `lxml` default `resolve_entities=True` on untrusted XML. |
| **XPath (C#)** | Parameterized XPath (`XsltArgumentList` / custom variable context) or input strictly validated as `enum`/alphanumeric (`^[A-Za-z0-9_-]+$`). | Raw user string concatenated into `SelectNodes("//user[@name='" + input + "']")`. |
| **Open Redirect** | Target URL verified as relative (`url.StartsWith("/") && !url.StartsWith("//") && !url.StartsWith("/\\")`, or ASP.NET `Url.IsLocalUrl(returnUrl)`), or host checked against an exact allowlist. | Raw query param (`?next=`, `?redirect=`) passed directly to `res.redirect()`, `Redirect()`, or `sendRedirect()`. *Trap:* `url.contains("trusted.com")` is bypassed by `https://evil.com?trusted.com`! |
| **SSRF** | Scheme + host + port are hardcoded from server config, and user input only populates a URL-encoded query param or `^[A-Za-z0-9_-]+$` path segment (no `@`, `../`, or `//` override). | User controls full URL or hostname/scheme, allowing requests to cloud metadata (`169.254.169.254`) or internal services. |
| **Deserialization / `eval`** | Input comes solely from signed/HMAC-verified internal payload or static code-gen build script (`ci_pipeline` with no external input). | Untrusted bytes/strings reach C# `BinaryFormatter`/`NetDataContractSerializer`/`TypeNameHandling.All`, Python `pickle.loads`/`eval()`/`exec()`/`yaml.load()` without `SafeLoader`. |
