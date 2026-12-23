# Example Prompt 01: Portfolio Repo Inventory & Active Signal Enrichment via `gh` CLI

Use this prompt (or adapt the file paths/org name) when asking an LLM to write a repeatable Python + `gh` CLI script instead of memorizing `gh api` / `jq` syntax.

---

## What I Tell the LLM

```markdown
Write a standalone Python 3 script (standard library only, calling the authenticated `gh` CLI via `subprocess`) to inventory and enrich repositories so I can see what tech stacks are running and which repos are actively deployed.

### 1. Data Source
- Read the list of repositories from `./portfolio-repos.csv` (columns: `asset_id`, `product_group`, `product_line`, `repo`).
- Also support an optional `--org <org-name>` mode that pulls repos directly from a GitHub org via `gh repo list`.

### 2. What to Look For Using `gh` CLI
For each repository:
- Primary language and full language breakdown (`gh repo view` + `gh api repos/{owner}/{repo}/languages`).
- Any `Dockerfile` base images (`FROM ...` lines found via `gh search code --repo {repo} "FROM " --filename Dockerfile` or fetching the Dockerfile content via `gh api`).

### 3. Active Repo Signals to Include
- GitHub topics (`repositoryTopics`)
- Whether the repo is archived (`isArchived`)
- Last commit / push timestamp (`pushedAt`)
- Most recent GitHub Actions workflow run (`gh run list -R {repo} --limit 1`) — workflow name, conclusion, and timestamp so I can tell whether CI/CD is actually running.

### 4. Desired Output
- Write a clean CSV (`output/01-repo-inventory-output.csv`) joining `asset_id`, `product_group`, `product_line`, `repo`, `primary_language`, `languages`, `dockerfile_base_images`, `topics`, `is_archived`, `last_pushed_at`, `latest_actions_workflow`, `latest_actions_conclusion`, `latest_actions_run_at`.
- Also write a Markdown summary table (`output/01-repo-inventory-output.md`) so I can preview or share it directly with engineering and product leadership.
- Handle missing topics, repos with no Actions runs, or repos with no Dockerfiles gracefully without crashing.
```
