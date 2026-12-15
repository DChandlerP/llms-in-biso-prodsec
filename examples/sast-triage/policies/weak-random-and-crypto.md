# Policy Sub-Markdown: Weak Random & Hashing (`weak-random-and-crypto.md`)

Applies to: Insecure pseudorandom number generators (`CWE-338`: `Math.random`, `java.util.Random`, Python `random`) and weak hashing algorithms (`CWE-328`: `MD5`, `SHA-1`).

## 1. Insecure Pseudorandom (`CWE-338`)
Trace the generated random value to every downstream sink:
- **TRUE POSITIVE** if used for: session IDs, auth/CSRF tokens, password resets, OTPs, API keys, or cryptographic salts.
- **FALSE POSITIVE** if used for: retry backoff/jitter, UI/display ordering, sampling, or non-security test data.

## 2. Weak Hashing (`CWE-328`)
Trace the digest output to where it is consumed:
- **TRUE POSITIVE** if used for: password hashing, digital signatures, auth tokens, HMACs, or tamper-proof integrity checks.
- **FALSE POSITIVE** if used solely for: checking whether a file changed for caching/ETags, in-memory cache keys, or non-security deduplication.
