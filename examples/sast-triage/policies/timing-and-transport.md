# Policy Sub-Markdown: Timing, Cookies, CSRF, Headers & TLS (`timing-and-transport.md`)

## Policies Covered
- `Observable Timing Discrepancy` (JavaScript, Java)
- `Missing HTTP Only option in cookie configuration` / `Missing Secure option` / `Permissive HTTP Only` / `Usage of default cookie/session configuration` (Java, C#, JavaScript)
- `Missing anti-forgery token attribute for Controller` (C#)
- `Missing Helmet configuration on HTTP headers` / `Missing server fingerprinting config` / `Permissive Access-Control-Allow-Origin` / `Missing origin check in message handler` / `Permissive origin in postMessage` (JavaScript, Java, C#)
- `Missing TLS validation` / `Missing SSL certificate verification` / `Missing or permissive SSL hostname verifier` / `Usage of naive Socket class to create SSL Socket` / `Usage of insecure HTTP / SMTP / WebSocket connection` (Java, C#, Python, JavaScript)

---

## Sub-Category Decision Trees

### 1. Observable Timing Discrepancy (JavaScript & Java)
*Why it over-fires:* Scanners flag standard string equality (`===`, `!==`, `.equals()`) whenever variable names loosely resemble "token", "key", "secret", "hash", or "password" — even when comparing public IDs or enums.

**Task:** Identify **both operands** of the comparison.
- **TRUE POSITIVE** (must use `crypto.timingSafeEqual()` or `MessageDigest.isEqual()`) if:
  - Comparing an attacker-supplied value against a **server-side secret** (API key, HMAC/webhook signature, static shared secret, password-reset token).
- **FALSE POSITIVE** if:
  - Comparing **non-secret values**: public IDs, status strings, `enum` names, feature flags, cache keys, or client-side UI state.
  - Comparing a string against `null`, `""`, or a fixed public constant (e.g., `authType === "Bearer"`).
  - Comparing **already-hashed passwords** via bcrypt/Argon2 `verify()` (which is already constant-time).

### 2. Cookie Configuration (`HttpOnly`, `Secure`, Default Session Config)
- **TRUE POSITIVE** if:
  - The cookie carries **session identifiers, auth tokens, or sensitive user state** and lacks `HttpOnly` (exposing it to XSS) or `Secure` (allowing plaintext HTTP transmission) in production.
- **FALSE POSITIVE / LOWER RISK** if:
  - The cookie is a **non-sensitive UI preference** intentionally read by client-side JavaScript (e.g., `theme=dark`, `locale=en-US`, `cookie_banner_dismissed=true`) — `HttpOnly` would break the feature.
  - `Secure` / `HttpOnly` / `SameSite` flags are enforced globally at the **API gateway, reverse proxy, or Kubernetes Ingress** (verify proxy config if available).

### 3. Missing Anti-Forgery Token Attribute for Controller (C#)
*Why it over-fires:* Scanners flag every `[HttpPost]`/`[HttpPut]`/`[HttpDelete]` ASP.NET controller action that lacks `[ValidateAntiForgeryToken]`.
- **FALSE POSITIVE** if:
  - The controller is a **stateless REST API authenticated via `Authorization: Bearer <JWT>` or API keys** (browsers do not automatically attach `Authorization` headers cross-site, so CSRF does not apply).
  - Global anti-forgery filtering (`AutoValidateAntiforgeryTokenAttribute`) is registered in `Startup.cs` / `Program.cs`.
- **TRUE POSITIVE** if:
  - The controller performs state-changing actions and relies on **browser-managed cookie authentication** without CSRF protection or `SameSite=Strict/Lax` enforcement.

### 4. HTTP Headers (Helmet), CORS & `postMessage`
- **Helmet / Server Fingerprinting:** Check whether security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, stripping `X-Powered-By`) are already injected upstream by an **API gateway, CDN, or Ingress controller**. If yes → **FALSE POSITIVE / infrastructure-mitigated**.
- **CORS (`Access-Control-Allow-Origin`):**
  - **TRUE POSITIVE** if `Access-Control-Allow-Origin: *` (or reflected arbitrary `Origin`) is paired with `Access-Control-Allow-Credentials: true` on an authenticated endpoint.
  - **FALSE POSITIVE** if `*` is used without credentials on a **public, unauthenticated read-only endpoint** (e.g., marketing/product catalog or public pricing data).
- **`postMessage` Origin Checks:** Flag **TRUE POSITIVE** if sensitive data or privileged actions are triggered by `window.addEventListener("message", ...)` without verifying `event.origin` against an exact allowlist.

### 5. TLS / SSL Validation & Insecure Protocols (HTTP, SMTP, WebSocket)
- **FALSE POSITIVE / LOWER RISK** if:
  - Disabled cert verification (`verify=False`, permissive `TrustManager` / `HostnameVerifier`) exists strictly inside **unit tests (`test_or_mock`) or local dev profiles** (`application-local.yml`).
  - `http://` or `ws://` targets `localhost` / `127.0.0.1`, in-cluster service mesh traffic with **mTLS enforced by Istio/Linkerd**, or XML namespace URIs (`http://www.w3.org/...`) mistakenly flagged as network calls.
  - Insecure SMTP (`port 25`) connects strictly to an internal mail relay inside a private VPC/network with no sensitive payload (still recommend STARTTLS, lower priority).
- **TRUE POSITIVE** (Critical/High) if:
  - Production code disables TLS certificate/hostname verification or transmits credentials/sensitive data over plaintext `http://`, `ws://`, or `ftp://` across untrusted networks.
