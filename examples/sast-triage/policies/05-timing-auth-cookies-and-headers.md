# Playbook 05: Timing Discrepancies, Cookies, CSRF, Headers & CORS (`05-timing-auth-cookies-and-headers.md`)

## Exact Policies Routed Here
- `Observable Timing Discrepancy` (JavaScript, Java)
- `Missing HTTP Only option in cookie configuration` / `Permissive HTTP Only option in cookie configuration` (Java, C#)
- `Missing Secure option in cookie configuration` / `Permissive cookie configuration` (Java, C#)
- `Usage of default cookie configuration` / `Usage of default session cookie configuration` (JavaScript)
- `Missing anti-forgery token attribute for Controller` (C#)
- `Missing Helmet configuration on HTTP headers` / `Missing server configuration to reduce server fingerprinting` (JavaScript)
- `Permissive Access-Control-Allow-Origin configuration` / `Unsanitized user input in Access-Control-Allow-Origin` (Java, C#)

---

## Why Static Analyzers Over-Fire Here
1. **Heuristic variable-name matching on `===` / `.equals()`:** Timing-discrepancy rules fire whenever a variable name contains words like `token`, `key`, `secret`, `hash`, `sig`, or `password` — even when comparing `authType === "Bearer"`, `status === "ACTIVE"`, or comparing a public object key.
2. **Non-auth UI cookies:** Setting `HttpOnly` on a `theme`, `locale`, or `cookie_consent` cookie breaks client-side JavaScript that intentionally reads it.
3. **Stateless REST APIs flagged for C# CSRF:** ASP.NET Core Web APIs authenticated via `Authorization: Bearer <JWT>` or API keys are immune to browser cookie CSRF, yet SAST rules blindly flag every `[HttpPost]` controller missing `[ValidateAntiForgeryToken]`.
4. **Gateway/Ingress-managed headers:** In containerized cloud/multi-cloud architectures, security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, stripping `X-Powered-By`) and cookie flags are frequently enforced at the API gateway, CDN, or Kubernetes Ingress rather than inside Express/Spring code.

---

## Mandatory Repo Checks Before Judging
1. **For Timing Discrepancies:** Read both operands of `===` / `!==` / `.equals()`. Confirm whether either operand is an actual **server-side secret** and whether the endpoint is network-reachable by an attacker who can measure response timing.
2. **For Cookies:** Identify the exact cookie name and purpose (auth/session vs. UI preference), and check `application.yml` (`server.servlet.session.cookie.*`), `Startup.cs` (`CookiePolicyOptions`), or Ingress/proxy config.
3. **For C# Anti-Forgery:** Inspect `Program.cs` / `Startup.cs` for `AddAuthentication(JwtBearerDefaults...)` vs. `AddCookie()`, `[ApiController]`, and `AutoValidateAntiforgeryTokenAttribute`.
4. **For CORS & Helmet:** Inspect `SecurityConfig.java`, Express middleware (`app.use(helmet())`, `app.disable('x-powered-by')`), `CorsConfiguration`, and whether `Access-Control-Allow-Credentials: true` is enabled.

---

## Per-Category Decision Trees & Code Patterns

### 1. Observable Timing Discrepancy (JavaScript & Java)

Inspect **both sides** of the comparison:

- **TRUE POSITIVE** (must use `crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b))` in Node.js or `MessageDigest.isEqual(aBytes, bBytes)` in Java) when:
  - Comparing an **attacker-supplied value** against a **server-side secret** (static API key, webhook HMAC signature, shared service secret, password-reset token, or session token) on a server-side endpoint.
- **FALSE POSITIVE** when:
  - Comparing **non-secret identifiers or metadata**: public IDs, `enum` values, HTTP header schemes (`tokenType === "Bearer"`), feature flags, routing keys, or cache keys.
  - Comparing against `null`, `undefined`, `""`, or checking length/presence (`if (apiKey === "")`).
  - Running inside **client-side browser code** comparing two values the browser user already possesses (there is no server secret to extract via timing!).
  - Comparing a **non-secret hash/ETag** (e.g., `if (requestEtag.equals(fileEtag))`).

```javascript
// FALSE POSITIVE: Checking auth header scheme or non-secret state (no secret material leaked)
if (authHeader.split(" ")[0] === "Bearer") { ... }
if (req.headers["x-cache-key"] === expectedKey) { ... } // public cache key

// TRUE POSITIVE: Non-constant-time comparison of webhook HMAC signature or static API key
if (req.headers["x-api-key"] === process.env.INTERNAL_API_KEY) { ... }
// FIX: Check buffer lengths match, then crypto.timingSafeEqual(a, b)
```

---

### 2. Cookie Configuration (`HttpOnly`, `Secure`, Default Session Config)

- **TRUE POSITIVE** when:
  - The cookie stores a **session ID, JWT/auth token, refresh token, or sensitive user state** AND lacks `HttpOnly` (readable by XSS via `document.cookie`) or lacks `Secure` (sent over plaintext HTTP) in production.
  - Express `express-session` uses default cookie settings without `cookie: { httpOnly: true, secure: true, sameSite: 'lax' }` and `name` left as default `connect.sid` on an internet-facing app.
- **FALSE POSITIVE / LOWER RISK** when:
  - **UI preference / client-read cookie:** Cookie stores non-sensitive UI state (`locale`, `theme`, `dismissedBanner`, `XSRF-TOKEN` intentionally read by Angular/Axios to mirror into `X-XSRF-TOKEN` header — note: **CSRF double-submit cookies MUST NOT be `HttpOnly`!**).
  - **Global enforcement verified:** `application.yml` (`server.servlet.session.cookie.http-only=true`, `.secure=true`), ASP.NET `CookiePolicyOptions` (`HttpOnly = HttpOnlyPolicy.Always`, `Secure = CookieSecurePolicy.Always`), or verified Ingress/proxy cookie rewriting enforces the flags.

---

### 3. Missing Anti-Forgery Token Attribute for Controller (C#)

- **FALSE POSITIVE / MITIGATED_BY_FRAMEWORK_OR_INFRA** when:
  - **Stateless Bearer/JWT/API-Key API:** Controller is decorated with `[ApiController]` and the app authenticates via `Authorization: Bearer ...` headers (no auth cookies). Browsers do not auto-attach `Authorization` headers on cross-site requests, so CSRF is not applicable.
  - **Global filter registered:** `Program.cs` / `Startup.cs` registers `options.Filters.Add(new AutoValidateAntiforgeryTokenAttribute())` globally.
  - **Read-only action:** Endpoint is `[HttpGet]`/`[HttpHead]`/`[HttpOptions]` and causes no state change.
- **TRUE POSITIVE** when:
  - State-changing `[HttpPost]` / `[HttpPut]` / `[HttpDelete]` action uses **cookie-based authentication** (`AddCookie()`, ASP.NET Identity cookies, Windows/NTLM auth) without `[ValidateAntiForgeryToken]` or global auto-validation (and check if `SameSite=None` weakens browser default protection).

---

### 4. Helmet, Server Fingerprinting & CORS (`Access-Control-Allow-Origin`)

- **Missing Helmet / Server Fingerprinting (`X-Powered-By`):**
  - If the Express app sits behind a **verified** API gateway / Ingress / CDN that strips `X-Powered-By` and injects `HSTS`, `CSP`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options` → **`MITIGATED_BY_FRAMEWORK_OR_INFRA`** (if external infra isn't in this repo, mark `NEEDS_HUMAN_REVIEW` or `accept_risk_or_monitor` at Low severity and note `app.use(helmet())` as defense-in-depth).
- **Permissive or Dynamic `Access-Control-Allow-Origin` (Java, C#):**
  - **TRUE POSITIVE (High)** when:
    - Code reflects arbitrary `request.getHeader("Origin")` into `Access-Control-Allow-Origin` **AND** sets `Access-Control-Allow-Credentials: true` (allows any malicious website to read authenticated user responses!).
    - Code uses `allowedOriginPatterns("*")` with `allowCredentials(true)` on an authenticated API.
  - **FALSE POSITIVE / ACCEPT_RISK (Info)** when:
    - `Access-Control-Allow-Origin: *` is set **WITHOUT** `Allow-Credentials: true` on a **public, unauthenticated read-only endpoint** (e.g., public product/pricing/partner catalog or marketing site).
    - Dynamic `Origin` header is checked against an **exact allowlist** (`ALLOWED_ORIGINS.contains(origin)`) before echoing back.
