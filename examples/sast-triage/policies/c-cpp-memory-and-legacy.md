# Policy Sub-Markdown: C / C++ Memory & Legacy APIs (`c-cpp-memory-and-legacy.md`)

## Policies Covered
- `The signal() API should be regarded as deprecated` (C / C++)
- `Overlapping source and destination buffers in sprintf(), snprintf(), vsprintf(), or vsnprintf()` (C / C++)
- `Integer overflow or wraparound when logic assumes result is larger than original value` (C / C++)
- `Calling free() on a pointer to memory not allocated via malloc()/calloc()/realloc()` (C / C++)

---

## Sub-Category Decision Trees

### 1. Deprecated `signal()` API
*Why it over-fires:* POSIX recommends `sigaction()` over `signal()` because `signal()` behavior varies across platforms (e.g., resetting the handler to `SIG_DFL` after delivery on older SysV systems).
- **LOWER RISK / FALSE POSITIVE (in security terms)** if:
  - `signal()` is used strictly to ignore `SIGPIPE` (`signal(SIGPIPE, SIG_IGN)`) or to set a simple `volatile sig_atomic_t` shutdown flag on `SIGTERM`/`SIGINT` in a single-threaded CLI or daemon.
  - Code is compiled only for modern glibc/BSD where `signal()` semantics are well-defined and the handler does not call async-signal-unsafe functions.
- **TRUE POSITIVE** if:
  - The signal handler calls **async-signal-unsafe functions** (`malloc`, `free`, `printf`, `syslog`, mutex locks) where reentrant signal delivery can corrupt heap state or deadlock a security-critical service.

### 2. Overlapping Buffers in `sprintf()` / `snprintf()`
*Why it over-fires:* Developers frequently append to a buffer using `snprintf(buf, sizeof(buf), "%s...", buf, ...)` — which is undefined behavior under the C standard — or scanners conservatively flag two pointers that might theoretically alias.
- **FALSE POSITIVE** if:
  - The destination buffer and all format/input arguments are **provably distinct arrays or allocations** that cannot overlap in memory.
- **TRUE POSITIVE** if:
  - The same buffer is passed as both destination and `%s` argument (`snprintf(buf, size, "%s/%s", buf, suffix)`). Recommend tracking the offset (`len += snprintf(buf + len, size - len, ...)`).

### 3. Integer Overflow & Non-Heap `free()`
- **Integer Overflow:**
  - **TRUE POSITIVE** (High/Critical) if the wrapped integer controls a **heap allocation size (`malloc(n * size)`)**, buffer copy length (`memcpy`), or array index using attacker-influenced values.
  - **FALSE POSITIVE** if inputs are strictly bounded upstream or the arithmetic is intentionally modular (e.g., checksum/hash/counter).
- **Non-Heap `free()`:**
  - **TRUE POSITIVE** (High/Critical) if a stack-allocated array, string literal, or offset pointer (`ptr + 1`) can reach `free()` on any execution path — this causes immediate memory corruption/crash.
  - **FALSE POSITIVE** only if the scanner misread conditional ownership tracking (e.g., a boolean `is_heap_allocated` flag that provably guards `free()`).
