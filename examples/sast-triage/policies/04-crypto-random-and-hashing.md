# Playbook 04: Cryptography, PRNG, Hashing, JWT & Unicode (`04-crypto-random-and-hashing.md`)

## Exact Policies Routed Here
- `Usage of insufficient random value` (JavaScript, Java)
- `Usage of weak pseudo-random number generator` / `PRNG` (Python)
- `Usage of weak hashing library (MD5)` / `(MDx)` / `(SHA-1)` / `(CRC32)` / `(Adler-32)` (C#, Python, JavaScript, Java)
- `Usage of ECB cipher mode` / `Usage of CBC (Cipher Block Chaining) mode with padding` / `Usage of weak encryption algorithm (DES/TripleDES)` (Java, C#)
- `Missing signature verification of JWT` (Python)
- `Missing support for integrity check` (Java)
- `Invisible bidirectional Unicode control characters` / `Invisible bidirectional Unicode characters` (JavaScript)

---

## Why Static Analyzers Over-Fire Here
1. **Purpose-blind rules:** Static rules flag every call to `Math.random()`, `new Random()`, `random.randint()`, `MD5`, `SHA-1`, `CRC32`, or `Adler-32` without checking *what the output is used for*.
2. **Non-security engineering idioms:** Retry backoff jitter, UI animations, A/B test sampling, HTTP `ETag` / file-change caching, hash-map keys, and archive checksums are completely safe uses of fast non-cryptographic functions.
3. **Gateway-verified JWTs:** In microservice/Kubernetes architectures, an API gateway or service mesh (Kong, Apigee, Envoy/Istio `RequestAuthentication`) often validates the JWT signature at the edge before forwarding claims to downstream services.
4. **Legitimate RTL localization:** "Trojan Source" Bidirectional Unicode rules trigger on legitimate Arabic, Hebrew, and Persian UI strings inside i18n translation files.

---

## Mandatory Repo Checks Before Judging
1. **Trace the exact output variable to EVERY sink** (never stop at the line where `Math.random()` or `MessageDigest.getInstance("MD5")` is called).
2. **Check the security property actually required:** Does this sink require *unpredictability* (secrets/tokens), *collision/preimage resistance against an attacker* (passwords/signatures/integrity), or merely *uniform distribution / fast change detection* (jitter/caching)?
3. **For JWTs:** Check Kubernetes/Ingress/Gateway configs and network policies to verify whether the service can be reached directly without passing through the gateway.

---

## Per-Category Decision Trees & Code Patterns

### 1. Insufficient Random / Weak PRNG (`Math.random`, `java.util.Random`, Python `random`)

Trace the generated value from `Line number` to every downstream consumer:

- **TRUE POSITIVE** (must switch to `crypto.randomBytes`/`crypto.randomUUID`, `java.security.SecureRandom`, or Python `secrets`) if the output is used for:
  - Session IDs, authentication tokens, bearer tokens, API keys, or refresh tokens
  - Password-reset tokens, magic login links, email verification codes, or OTPs
  - CSRF tokens, OAuth `state`/`nonce` values, or cryptographic keys/salts/IVs
  - Unpredictable "capability URLs" (e.g., private share links whose secrecy enforces access control)
  - Temporary filenames in shared world-writable directories (e.g., `/tmp`) where symlink/race attacks matter
- **FALSE POSITIVE** if the output is used **solely** for:
  - Exponential backoff / retry jitter (`delayMs + Math.random() * 250`)
  - UI aesthetics (random avatar color, animation delay, chart jitter, React demo keys)
  - Telemetry sampling (`if (random.random() < 0.05) log_metric()`), load-balancing tie-breaking, or non-security shuffling
  - Synthetic test data inside `test_or_mock`

```javascript
// FALSE POSITIVE: Retry jitter — attacker predicting retry delay gains nothing
const backoffMs = baseDelay * Math.pow(2, attempt) + Math.floor(Math.random() * 200);

// TRUE POSITIVE: Password reset token generated with Math.random() (predictable PRNG state)
const resetToken = Math.random().toString(36).substring(2) + Date.now().toString(36);
```

---

### 2. Weak Hashing (`MD5`, `MDx`, `SHA-1`, `CRC32`, `Adler-32`)

Trace the digest output to where it is stored, compared, or transmitted:

- **TRUE POSITIVE** if used for:
  - **Password storage** (must use Argon2id, bcrypt, scrypt, or PBKDF2-HMAC-SHA256)
  - **Digital signatures, code signing, or certificate validation**
  - **Security integrity verification over attacker-supplied data** (e.g., verifying a webhook payload or signed cookie — use HMAC-SHA256)
  - **Generating security tokens or deriving encryption keys**
- **FALSE POSITIVE** if used **solely** for:
  - **Checking whether a file or asset has changed for caching / HTTP `ETag`s / CDN cache-busting** (e.g., `app.<md5>.js` or checking if a static config file changed on disk)
  - **In-memory cache keys** or hash-table bucketing (e.g., hashing a composite query object to look up an in-memory/Redis cache entry where no attacker collision enables cross-tenant data leak — *check if tenantId is included in the key!*)
  - **Non-security deduplication, sharding, or transport error detection** (`CRC32`/`Adler-32` for zip/zlib/network framing checksums)

```java
// FALSE POSITIVE: Checking if a static file changed to compute a cache ETag
String etag = DigestUtils.md5Hex(Files.readAllBytes(staticAssetPath));
response.setHeader("ETag", "\"" + etag + "\"");

// TRUE POSITIVE: Hashing user passwords with unsalted MD5
String storedHash = DigestUtils.md5Hex(user.getPassword());
```
- **SUBTLE TRAP:** Using `MD5(queryParams)` as a **shared multi-tenant cache key** without hashing `tenantId` or using a non-collision-resistant hash over attacker-controlled binary blobs in a shared cache can enable **cache poisoning** if an attacker can craft an MD5 chosen-prefix collision. Verify whether the cache is single-tenant/static or multi-tenant with attacker-controlled inputs.

---

### 3. Weak Ciphers & Modes (`ECB`, `CBC` with Padding, `DES`/`TripleDES`)

- **TRUE POSITIVE** when:
  - `DES` / `TripleDES` or `AES/ECB` encrypts sensitive business data, PII, credentials, or session payloads in production (ECB leaks plaintext block patterns; DES has a 56-bit key). Recommend **AES-256-GCM**.
  - `AES/CBC/PKCS5Padding` is used **without** an Encrypt-then-MAC integrity check (HMAC-SHA256) on ciphertext that an external attacker can modify and submit to a decryption endpoint that exposes padding errors or timing differences (padding oracle).
- **FALSE POSITIVE / NEEDS_HUMAN_REVIEW** when:
  - Strictly required to interoperate with an external legacy partner/protocol (note compensating controls such as TLS transport + authenticated envelope, and escalate for risk acceptance).
  - Strictly inside `test_or_mock`.

---

### 4. Missing JWT Signature Verification (Python)

- **TRUE POSITIVE (Critical)** when:
  - `jwt.decode(token, options={"verify_signature": False})` (or `verify=False`) extracts `sub`, `roles`, `org_id`, or `scope` used for **authentication or authorization decisions** on a directly reachable endpoint.
- **MITIGATED_BY_FRAMEWORK_OR_INFRA / NEEDS_HUMAN_REVIEW** when:
  - The service sits strictly behind an API gateway / Istio `RequestAuthentication` that cryptographically verifies the JWT signature and strips untrusted headers, AND the service only decodes the verified token to read user display/logging metadata.
  - **Hard Rule:** Unless you can verify the gateway/mesh config in the repo proving direct bypass is impossible, return **`NEEDS_HUMAN_REVIEW`** and list the gateway/network policy in `missing_context`!

---

### 5. Invisible Bidirectional Unicode Control Characters (JavaScript)

- **TRUE POSITIVE (Critical)** when:
  - Bidi override/isolate characters (`U+202A`–`U+202E`, `U+2066`–`U+2069`, `U+200E`/`U+200F`) appear inside **executable code logic, conditionals, comments surrounding statements, or security checks** (classic **Trojan Source** CVE-2021-42574 supply-chain attack where code executes differently than it visually renders).
- **FALSE POSITIVE** when:
  - Characters appear **exclusively inside string literals within i18n/localization bundles** (e.g., `locales/ar.json`, `locales/he.json`, Arabic/Hebrew UI labels, currency/date formatting strings) with zero executable logic obscured.
