# Playbook 02: XSS, Client DOM & Cross-Origin Messaging (`02-xss-and-client-dom.md`)

## Exact Policies Routed Here
- `Unsanitized user input in dynamic HTML insertion (XSS)` (JavaScript)
- `Unsanitized user input in raw HTML strings (XSS)` (JavaScript)
- `Usage of manual HTML sanitization (XSS)` (JavaScript, Python)
- `Unsanitized user input in React inner HTML method (XSS)` (JavaScript)
- `Angular DOM manipulation with unsanitized user input (XSS)` (JavaScript)
- `Usage of Angular DomSanitizer bypass security methods (XSS)` (JavaScript)
- `Angular Cross-Site Script Inclusion (XSSi) vulnerability` (JavaScript)
- `Unsanitized user input in HTTP response (XSS)` / `output stream (XSS)` / `'echo' function (XSS)` (Java, C#, Kotlin: Ktor, Go, PHP)
- `Missing origin check in message handler` / `Permissive origin in postMessage` (JavaScript)

---

## Why Static Analyzers Over-Fire Here
1. **JSON APIs misclassified as HTML XSS:** Server-side rules frequently flag Java/Spring, C#, Kotlin/Ktor, or Go endpoints returning user input inside `application/json` or `text/plain` responses — browsers do **not** parse JSON responses as executable HTML.
2. **Upstream DOMPurify / sanitization missed:** React `dangerouslySetInnerHTML` and Angular `bypassSecurityTrustHtml` are flagged unconditionally even when the previous line runs `DOMPurify.sanitize(html)`.
3. **Static/CMS/developer-authored markup:** Marketing, documentation, or design-system components frequently inject static HTML or compiled SVG icons bundled at build time, not user-supplied data.
4. **Framework auto-escaping ignored:** React `{value}`, Angular `{{ value }}`, Thymeleaf `th:text`, and Razor `@Model.Name` auto-escape HTML by default; scanners still fire on variable names or manual helper wrappers.

---

## Mandatory Repo Checks Before Judging
1. **Check `Content-Type` (Server-side XSS):** Inspect controller annotations (`@RestController`, `produces = MediaType.APPLICATION_JSON_VALUE`, `Content-Type: application/json`, `c.JSON(...)`, `call.respond(...)`) AND check whether `X-Content-Type-Options: nosniff` is configured.
2. **Check the exact data source (Client-side XSS):** Does the HTML come from an untrusted user input / URL param (`location.search`, `location.hash`, `document.referrer`), a multi-user database field, or a static bundled JSON/CMS asset?
3. **Check for sanitizer libraries:** Look in `package.json` and imports for `dompurify`, `sanitize-html`, `isomorphic-dompurify`, or OWASP Java Encoder. Check whether unsafe DOMPurify config options were passed (e.g., `ADD_TAGS: ['script']` or `ALLOW_UNKNOWN_PROTOCOLS: true`).
4. **Check `postMessage` listeners:** Look for `event.origin === ALLOWED_ORIGIN` checks and inspect what action the handler performs when a message arrives.

---

## Per-Category Decision Trees & Code Patterns

### 1. Server-Side HTTP Response / Output Stream XSS (Java, C#, Kotlin: Ktor, Go)

- **MITIGATED_BY_FRAMEWORK_OR_INFRA / FALSE POSITIVE** when:
  - Endpoint returns strict **`application/json`** (e.g., Spring `@RestController` returning a POJO/DTO serialized by Jackson, or `ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(...)`).
  - Endpoint explicitly sets `Content-Type: text/plain` (or `application/octet-stream` with `Content-Disposition: attachment`) AND `X-Content-Type-Options: nosniff` prevents MIME sniffing.
  - Reflected value is strictly constrained to a safe type (`UUID`, `Integer`, `enum`, ISO date) or encoded with OWASP `Encode.forHtml()` / `HtmlUtils.htmlEscape()`.
- **TRUE POSITIVE** when:
  - Untrusted input is written raw to `HttpServletResponse.getWriter().write(...)`, `OutputStream`, `Response.Write(...)`, Ktor `call.respondText(..., ContentType.Text.Html)`, or Go `fmt.Fprintf(w, ...)` when the response is `text/html` (or lacks an explicit non-HTML `Content-Type`, enabling browser MIME sniffing).

```java
// FALSE POSITIVE: Spring @RestController returning JSON (Jackson escapes JSON, not text/html)
@RestController
public class LookupController {
    @GetMapping(value = "/api/echo", produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, String> echo(@RequestParam String q) {
        return Map.of("query", q);
    }
}

// TRUE POSITIVE: Raw user input written directly into text/html servlet response
response.setContentType("text/html");
response.getWriter().write("<h1>Results for " + request.getParameter("q") + "</h1>");
```

---

### 2. Dynamic HTML Insertion, React `dangerouslySetInnerHTML` & Angular `DomSanitizer`

- **FALSE POSITIVE** when:
  - Input is sanitized immediately before the sink with a vetted sanitizer using safe defaults:
    ```tsx
    // FALSE POSITIVE: Sanitized via DOMPurify immediately prior to sink
    const clean = DOMPurify.sanitize(rawHtml);
    return <div dangerouslySetInnerHTML={{ __html: clean }} />;
    ```
  - The injected HTML is a **compile-time static string, hardcoded SVG icon, or trusted build-time markdown** with zero runtime interpolation of user/URL/API input.
  - The value is assigned to `.textContent` / `.innerText` rather than `.innerHTML` (scanner misclassified the DOM sink).
- **TRUE POSITIVE** when:
  - `el.innerHTML = ...`, `document.write(...)`, `$(el).html(...)`, `dangerouslySetInnerHTML`, or Angular `sanitizer.bypassSecurityTrustHtml(val)` / `bypassSecurityTrustUrl(val)` receives runtime data from URL params, `localStorage`, or API responses containing user-authored text without DOMPurify.
- **SUBTLE TRAPS:**
  - **Manual regex sanitization (`Usage of manual HTML sanitization`):** Stripping `<script>` with `.replace(/<script.*?>/gi, "")` is **ALWAYS a TRUE POSITIVE** if user input reaches an HTML sink — trivially bypassed by `<img src=x onerror=alert(1)>` or `<svg onload=...>`.
  - **`javascript:` URI injection:** Even if HTML tags are stripped, putting unsanitized input into `href`, `src`, or `bypassSecurityTrustUrl()` allows `javascript:alert(1)` unless the protocol is strictly allowlisted to `https:` / `http:` / relative `/`.
  - **Angular XSSi (Cross-Site Script Inclusion):** Check whether Angular JSONP (`HttpClient.jsonp`) or dynamic `<script src=...>` loads an untrusted or user-controlled URL; flag **FALSE POSITIVE** if the URL is a hardcoded first-party/CDN origin.

---

### 3. `postMessage` & Window Message Handler Origin Checks (JavaScript)

- **FALSE POSITIVE** when:
  - **Message listener (`window.addEventListener("message", handler)`):** The handler checks `event.origin` using **exact equality** against a hardcoded allowlist (`if (!ALLOWED_ORIGINS.includes(event.origin)) return;`) before touching `event.data`.
  - **Sender (`postMessage(data, "*")`):** The payload contains **strictly public, non-sensitive UI coordination signals** (e.g., `{ type: "IFRAME_HEIGHT", height: 420 }`, `{ type: "THEME_CHANGE", theme: "dark" }`) — no tokens, no PII, no session identifiers. Downgrade to `Info` / `accept_risk_or_monitor`.
- **TRUE POSITIVE** when:
  - **Listener without valid origin check** performs privileged actions (`innerHTML`, `eval`, state mutation, API calls with user credentials, redirect) on `event.data`.
  - **Sender with `"*"` targetOrigin** transmits auth tokens, session IDs, user PII, or internal API keys.
- **SUBTLE TRAP:** `if (event.origin.includes("example.com"))` or `event.origin.endsWith("example.com")` is **BYPASSABLE** via `https://evilexample.com` or `https://example.com.attacker.net` → **TRUE POSITIVE**! Must parse `new URL(event.origin)` and compare exact `origin` or exact `hostname`.
