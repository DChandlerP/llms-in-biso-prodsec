# GitHub CLI (`gh`) Live Demos & Pre-Captured Backup Outputs

Every example here runs against **real, publicly available GitHub organizations and repositories** (`spring-projects`, `spring-guides`, `OWASP`, and `apache`) — with the exact **LLM prompt**, **runnable script / CLI commands**, and **pre-captured CSV & Markdown backup outputs** in case Wi-Fi or API rate limits interrupt a live demo.

---

## Demo 01: Portfolio Repo Discovery & Active Signals (Slide 9)

- **Input CSV:** [`portfolio-repos.csv`](./portfolio-repos.csv) *(8 public repos mapped to sample Asset IDs & Product Groups)*
- **Example Prompt:** [`01-repo-inventory-prompt.md`](./01-repo-inventory-prompt.md)
- **Runnable Script:** [`01-repo-inventory.py`](./01-repo-inventory.py) *(uses GitHub REST & Git Trees APIs via `gh` — avoids the 10 req/min code-search limit)*
- **Backup Outputs:** [`output/01-repo-inventory-output.md`](./output/01-repo-inventory-output.md) | [`output/01-repo-inventory-output.csv`](./output/01-repo-inventory-output.csv)

### Live Commands
```bash
# Run full enrichment script against the sample portfolio CSV (takes ~15-20s)
python3 examples/gh-cli/01-repo-inventory.py

# Or run directly against any public GitHub org (e.g., spring-projects)
python3 examples/gh-cli/01-repo-inventory.py --org spring-projects --limit 6

# Quick 1-liner for stage demo (languages, last push, topics, archived status)
gh repo list spring-projects --limit 8 \
  --json name,primaryLanguage,pushedAt,repositoryTopics,isArchived \
  --jq '.[] | [.name, (.primaryLanguage.name // "None"), .pushedAt[0:10], ([(.repositoryTopics // [])[].name] | join(",")), .isArchived] | @tsv'
```

### What Stands Out in the Captured Output
- `spring-guides/gs-spring-boot-kubernetes` immediately surfaces **`openjdk:8-jdk-alpine` / `openjdk:8-jre-alpine`** (EOL Java 8 base images!).
- `OWASP/railsgoat` surfaces **`ruby:2.6.5`** alongside `ruby:3.4.1`, while `OWASP/threat-dragon` shows SHA-256 pinned images (`node:24.22.2-alpine@sha256:...`).
- Every repo is enriched with **GitHub topics**, **last push date**, and **latest GitHub Actions workflow run** so you can distinguish active pipelines from stale repos.

---

## Demo 02: Non-Default CVE & Security Config Search (Slide 18)

- **Example Prompt:** [`02-cve-config-scan-prompt.md`](./02-cve-config-scan-prompt.md)
- **Runnable Script:** [`02-cve-config-scan.py`](./02-cve-config-scan.py) *(3 public org scans spaced 2.5s apart to stay cleanly under code-search burst limits)*
- **Backup Outputs:** [`output/02-cve-config-scan-output.md`](./output/02-cve-config-scan-output.md) | [`output/02-cve-config-scan-output.csv`](./output/02-cve-config-scan-output.csv)

### Live Commands
```bash
# Run full CVE/config scan + enrichment script (~15-20s)
python3 examples/gh-cli/02-cve-config-scan.py

# Quick 1-liners for live stage demo:
# 1. Tomcat DefaultServlet readonly in web.xml (CVE-2025-24813)
gh search code --owner apache "readonly" --filename web.xml --limit 6

# 2. Spring Security CSRF disabled
gh search code --owner OWASP "csrf().disable()" --limit 5

# 3. Spring Boot Actuator health.show-details
gh search code --owner spring-projects "management.endpoint.health.show-details" --limit 5
```

### Why This Proves You Need LLM + Repo Context Filtering
- `apache/tomcat` & `apache/tomee` match `readonly` inside **`<!-- ... -->` XML comments**; `apache/hop` matches `<role-name>hop-readonly</role-name>` (a role name, not `DefaultServlet readonly=false`).
- `OWASP/crAPI` matches `csrf().disable()` right next to **`SessionCreationPolicy.STATELESS`** — an LLM checks whether disabling CSRF is intentional for a stateless API.
- `spring-projects/spring-boot-data-geode` matches `management.endpoint.health.show-details=always`, but the enriched metadata immediately reveals it's a **`sample_or_docs`** file last pushed in **`2023-11-01`** with **`None`** GitHub Actions runs — not a live production service.
