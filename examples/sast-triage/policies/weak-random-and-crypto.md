# Policy Sub-Markdown: Weak Random, Hashing & Crypto (`weak-random-and-crypto.md`)

## Policies Covered
- `Usage of insufficient random value` (JavaScript, Java)
- `Usage of weak pseudo-random number generator` (Python)
- `Usage of weak hashing library (MD5)` / `(SHA-1)` (C#, Python, JavaScript, Java)
- `Usage of ECB cipher mode` / `CBC mode with padding` / `Weak encryption algorithm (DES/TripleDES)` (Java, C#)
- `Missing signature verification of JWT` (Python)
- `Invisible bidirectional Unicode control characters` (JavaScript)

---

## Sub-Category Decision Trees

### 1. Insecure Pseudorandom (`Math.random()`, `java.util.Random`, Python `random`)
*Why it over-fires:* Scanners flag every non-cryptographic PRNG call regardless of what the random number is actually used for.

**Task:** Trace the generated value from the flagged line to **every downstream sink**.
- **TRUE POSITIVE** (must replace with `crypto.randomBytes` / `SecureRandom` / `secrets`) if the value is used for:
  - Session IDs, authentication tokens, API keys, or bearer tokens
  - Password-reset links, magic links, invite codes, or OTPs
  - CSRF tokens, OAuth `state`/`nonce` values, or cryptographic salts/IVs
  - Unpredictable resource URLs or access-control tokens
- **FALSE POSITIVE** if the value is used solely for:
  - Retry backoff / jitter intervals (`baseDelay + Math.random() * 500`)
  - UI/visual elements (colors, animations, placeholder IDs, DOM keys)
  - Traffic sampling, A/B bucket assignment, or load-balancing tie-breakers
  - Generating mock/synthetic data in unit tests (`test_or_mock`)

### 2. Weak Hashing (`MD5` / `SHA-1`)
*Why it over-fires:* Developers legitimately use MD5/SHA-1 for fast, non-cryptographic fingerprinting where collision resistance against an active attacker is irrelevant.

**Task:** Trace the resulting hash digest to where it is stored, compared, or transmitted.
- **TRUE POSITIVE** if used for:
  - Password hashing (must use Argon2id, bcrypt, or scrypt)
  - Digital signatures, certificate verification, or code-signing integrity
  - Auth token generation, HMACs, or tamper-proof integrity checks over attacker-controlled data
- **FALSE POSITIVE** if used solely for:
  - **Checking whether a file or asset changed** for caching, HTTP `ETag`s, or build-cache invalidation
  - In-memory cache keys or hash-map partitioning
  - Non-security content deduplication or deterministic telemetry/correlation IDs

### 3. Weak Ciphers & Modes (`ECB`, `CBC` with Padding, `DES`/`TripleDES`)
- **TRUE POSITIVE** if:
  - Encrypting sensitive data (PII, credentials, tokens, payment/customer records) in production with `DES`/`3DES` or `AES/ECB`.
  - Using `AES/CBC` without authentication (Encrypt-then-MAC) on attacker-accessible ciphertext where a padding oracle is reachable.
- **FALSE POSITIVE / LOWER RISK** if:
  - Interoperating with an immutable legacy third-party protocol that mandates the cipher (flag as `NEEDS_HUMAN_REVIEW` with compensating controls noted), or inside unit tests.

### 4. Missing JWT Signature Verification (Python)
- **TRUE POSITIVE** (Critical) if:
  - `jwt.decode(token, options={"verify_signature": False})` is used to make **authentication or authorization decisions** on incoming requests.
- **FALSE POSITIVE / LOWER RISK** if:
  - Signature was **already cryptographically verified upstream** (e.g., by an API gateway, Envoy/Istio `RequestAuthentication`, or Kong/Apigee), and the service only decodes the payload to read non-privileged display claims (e.g., `sub` for logging). Still verify the service is **not directly reachable** bypassing the gateway.

### 5. Invisible Bidirectional Unicode Control Characters (JavaScript)
*Why it over-fires:* "Trojan Source" rules flag Unicode directional control characters (`U+202A`–`U+202E`, `U+2066`–`U+2069`) anywhere in a file.
- **TRUE POSITIVE** (Critical) if:
  - Bidirectional control characters appear inside **executable code logic, conditionals, comments masking active statements, or string comparisons** (potential Trojan Source supply-chain attack).
- **FALSE POSITIVE** if:
  - They appear exclusively inside **legitimate right-to-left (RTL) localization / i18n text** (Arabic, Hebrew, Persian UI strings) in translation bundles or display copy.
