# Policy Sub-Markdown: Input Sanitization (`input-sanitization.md`)

Applies to:
- `Usage of trusted and untrusted data inside the same data structure`
- `Unsanitized user input in dynamic HTML insertion (XSS)` / `HTTP response (XSS)`
- `Unsanitized dynamic input in file path` / `file system operation` / `file path resolution`
- `Unsanitized input in SQL query` (e.g., Java / Spring)
- `Unsanitized dynamic input in regular expression` (ReDoS)
- `Unsanitized user input in OS command`

## Triage Checklist
1. **User Exposure & Control**:
   - Trace the flagged variable backward to its origin. Is this input actually exposed to or controlled by an external user, or does it come from internal config, DB constants, or build-time values?
2. **Upstream Sanitization or Validation**:
   - Static analyzers often miss custom validation helpers, parameterized query wrappers, path-canonicalization checks (`Path.normalize()` + `.startsWith()`), or HTML encoders executed earlier in the call chain. Trace callers to verify whether sanitization already happened elsewhere in the flow.
3. **Enums & Allowlists**:
   - Check if the input is constrained to an `enum`, switch/case allowlist, or fixed set of UI choices so a user can only select known-safe values.
4. **Mixed Trusted/Untrusted Structures**:
   - If the finding flags combining trusted and untrusted fields in the same object/map, check whether any downstream consumer treats the untrusted field as trusted (e.g., auth/role/SQL) or simply serializes it as plain user data.
5. **True Positive Criteria**:
   - Flag as a true positive only if untrusted user input reaches the dangerous sink without upstream validation, parameterization, or enum/allowlist constraints.
