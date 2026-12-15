# Policy Sub-Markdown: Input Sanitization (`input-sanitization.md`)

Applies to: SQL injection, XSS / dynamic HTML insertion, path traversal, OS command injection, ReDoS / dynamic regex, mixed trusted/untrusted data structures.

## Triage Checklist
1. **User Exposure & Control**:
   - Trace the flagged variable backward to its origin. Is this input actually exposed to or controlled by an external user, or does it come from internal config/constants?
2. **Upstream Sanitization or Validation**:
   - Static analyzers often miss custom validation helpers, parameterized query wrappers, or HTML encoders executed earlier in the call chain. Trace callers to verify whether sanitization already happened elsewhere in the flow.
3. **Enums & Allowlists**:
   - Check if the input is constrained to an `enum`, switch/case allowlist, or fixed set of UI choices so a user can only select known-safe values.
4. **True Positive Criteria**:
   - Flag as a true positive only if untrusted user input reaches the dangerous sink without upstream validation, parameterization, or enum/allowlist constraints.
