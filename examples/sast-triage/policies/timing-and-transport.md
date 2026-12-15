# Policy Sub-Markdown: Timing, Cookies & Transport (`timing-and-transport.md`)

Applies to:
- `Observable Timing Discrepancy` (JavaScript / Java)
- `Missing HTTP Only option in cookie configuration` / `Missing Secure option in cookie configuration`
- `Missing anti-forgery token attribute for Controller`
- `Missing Helmet configuration on HTTP headers`
- `Missing TLS validation` / `Missing SSL certificate verification` / `Usage of insecure HTTP connection`

## Triage Checklist
1. **Observable Timing Discrepancy**:
   - Check what is being compared with `===` / `.equals()`.
   - **TRUE POSITIVE**: Comparing HMACs, API keys, webhook signatures, or password-reset tokens.
   - **FALSE POSITIVE**: Comparing public IDs, status enums, feature flags, or non-secret strings.
2. **Cookies, Headers & CSRF**:
   - Check if the cookie is a session/auth cookie (high risk) vs. a non-sensitive UI preference cookie (low risk).
   - Check if security headers (Helmet/CSP/HSTS) or CSRF protections are enforced upstream at the API gateway, ingress, or framework default.
3. **TLS / SSL Validation**:
   - Confirm whether disabled cert verification lives in test/local dev profiles vs. production outbound clients.
