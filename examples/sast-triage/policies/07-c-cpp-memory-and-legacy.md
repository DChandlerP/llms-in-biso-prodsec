# Playbook 07: C / C++ Memory Safety & Legacy POSIX APIs (`07-c-cpp-memory-and-legacy.md`)

## Exact Policies Routed Here
- `The signal() API should be regarded as deprecated` (C / C++)
- `C standards specify that the results are undefined if a call to sprintf(), snprintf(), vsprintf(), or vsnprintf() would cause copying to take place between objects that overlap (e.g., if the target string array and one of the supplied input arguments refer to the same buffer).` (C / C++)
- `The software performs a calculation that can produce an integer overflow or wraparound, when the logic assumes that the resulting value will always be larger than the original value` (C / C++)
- `The software calls free() on a pointer to memory that has a short lifetime and was not allocated using associated heap allocation functions such as malloc(), calloc(), or realloc().` (C / C++)

---

## Why Static Analyzers Over-Fire Here
1. **POSIX portability vs. real security exploitability:** `signal()` is flagged broadly as a portability warning (older SysV systems reset handlers to `SIG_DFL` after first invocation), even when the code simply ignores `SIGPIPE` or sets an atomic flag on `SIGTERM` on modern Linux/glibc.
2. **Conservative pointer-alias warnings on `snprintf`:** Static analyzers sometimes flag `snprintf(dst, sz, "%s", src)` even when `dst` and `src` are provably distinct buffers — conversely, developers genuinely do write `snprintf(buf, sz, "%s...", buf, ...)` which IS undefined behavior under C99/C11.
3. **Ownership tracking confusion on `free()`:** Analyzers may miss a guard boolean or branch condition that guarantees `free()` is only called on heap-allocated paths.

---

## Mandatory Repo Checks Before Judging
1. **Check target platform & build flags:** Inspect `Makefile` / `CMakeLists.txt` (Linux glibc vs. embedded RTOS vs. Windows MSVC, compiler sanitizers `-fsanitize=address,undefined`).
2. **Check whether untrusted/network input reaches the function.**
3. **Trace exact pointer declarations and lifetimes** (stack array vs. `static` vs. string literal vs. `malloc`/`calloc`/`strdup`).

---

## Per-Category Decision Trees & Code Patterns

### 1. Deprecated `signal()` API
- **FALSE POSITIVE / LOWER RISK (`accept_risk_or_monitor`, Low/Info)** when:
  - Used solely to ignore a signal (`signal(SIGPIPE, SIG_IGN)`) or restore defaults (`SIG_DFL`).
  - Installs a minimal shutdown handler that **only** writes to a `volatile sig_atomic_t` flag (`g_stop = 1;`) on `SIGINT`/`SIGTERM`, performs zero heap/I/O operations, and targets modern Linux/BSD.
- **TRUE POSITIVE (Medium/High)** when:
  - The installed handler calls **async-signal-unsafe functions** (`malloc`, `free`, `printf`, `fprintf`, `syslog`, `pthread_mutex_lock`, C++ `std::string` allocations) where repeated/concurrent signals can corrupt heap memory or deadlock a daemon/service. Recommend migrating to `sigaction()` + async-signal-safe flag handling.

---

### 2. Overlapping Buffers in `sprintf()` / `snprintf()` / `vsprintf()` / `vsnprintf()`
- **FALSE POSITIVE** when:
  - The destination buffer and every format/string argument are **provably distinct arrays or heap allocations** with zero aliasing.
- **TRUE POSITIVE (Medium/High)** when:
  - The destination buffer appears as one of its own `%s` arguments (undefined behavior under C99 §7.19.6.5 — silently truncates or corrupts data across glibc/musl versions!):
    ```c
    // TRUE POSITIVE: Overlapping source and destination (Undefined Behavior)
    snprintf(buf, sizeof(buf), "%s/%s", buf, next_segment);

    // FIX: Track written offset instead of reading from destination
    size_t len = strlen(buf);
    snprintf(buf + len, sizeof(buf) - len, "/%s", next_segment);
    ```
  - Also escalate to **High/Critical** if `sprintf` (unbounded, without `n`) writes attacker-influenced strings into a fixed stack/heap buffer (classic buffer overflow).

---

### 3. Integer Overflow / Wraparound
- **TRUE POSITIVE (High/Critical)** when:
  - Attacker-controlled or untrusted size/count values can wrap around (signed UB or unsigned wrap) and feed into **`malloc(count * elem_size)`**, `realloc()`, `memcpy()`/`memmove()` length, or array indexing — enabling undersized heap allocation followed by heap buffer overflow!
- **FALSE POSITIVE** when:
  - Inputs are provably bounded well below `INT_MAX`/`SIZE_MAX` upstream (e.g., `if (n > MAX_ITEMS) return -1;` where `MAX_ITEMS * sizeof(T)` cannot overflow), OR wraparound is intentional unsigned modular arithmetic (e.g., hash/CRC/ring-buffer counter) that never sizes a buffer.

---

### 4. `free()` on Non-Heap Memory
- **TRUE POSITIVE (Critical/High)** when:
  - Any reachable execution path passes a stack array (`char buf[64]`), string literal (`"default"`), global/static address, or interior pointer (`ptr + offset`) to `free()` — causes immediate heap corruption / crash / exploitable memory corruption.
- **FALSE POSITIVE** ONLY when:
  - An explicit ownership guard (e.g., `if (allocated_on_heap) free(ptr);` or `if (ptr != stack_buf) free(ptr);`) provably prevents any non-heap pointer from reaching `free()` on every path (cite the exact guard lines).
