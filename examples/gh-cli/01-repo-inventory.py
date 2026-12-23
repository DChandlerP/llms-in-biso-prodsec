#!/usr/bin/env python3
"""
Demo 01: Enrich a portfolio repo CSV (or GitHub org) using the `gh` CLI.

Pulls primary language, language breakdown, Dockerfile FROM base images,
GitHub topics, archived status, last push timestamp, and latest GitHub Actions
workflow run, then writes both CSV and Markdown backup reports.

Usage:
  python3 01-repo-inventory.py --input portfolio-repos.csv
  python3 01-repo-inventory.py --org spring-projects --limit 8
"""

from __future__ import annotations

import argparse
import base64
import csv
import json
import re
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
OUT_DIR = BASE_DIR / "output"


def run_gh(args: list[str]) -> str | None:
    proc = subprocess.run(
        ["gh", *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def run_gh_json(args: list[str]):
    out = run_gh(args)
    if not out:
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return None


def get_dockerfile_froms(repo: str) -> list[str]:
    """Find Dockerfiles via Git Trees REST API (avoids 10/min code-search limit) and extract FROM base images."""
    tree = run_gh_json(["api", f"repos/{repo}/git/trees/HEAD?recursive=1"])
    if not isinstance(tree, dict):
        return []
    df_paths = [
        item["path"]
        for item in (tree.get("tree") or [])
        if item.get("type") == "blob" and Path(item.get("path", "")).name == "Dockerfile"
    ][:3]
    if not df_paths:
        return []

    bases: list[str] = []
    for path in df_paths:
        blob = run_gh_json(["api", f"repos/{repo}/contents/{path}"])
        if not isinstance(blob, dict) or not blob.get("content"):
            continue
        try:
            decoded = base64.b64decode(blob["content"]).decode("utf-8", errors="replace")
        except Exception:
            continue
        for line in decoded.splitlines():
            m = re.match(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", line, re.IGNORECASE)
            if m:
                img = m.group(1)
                if img not in bases:
                    bases.append(img)
    return bases


def enrich_repo(entry: dict[str, str]) -> dict[str, str]:
    repo = entry["repo"]
    meta = run_gh_json([
        "repo", "view", repo,
        "--json", "nameWithOwner,primaryLanguage,pushedAt,isArchived,repositoryTopics,url",
    ]) or {}

    langs_raw = run_gh_json(["api", f"repos/{repo}/languages"]) or {}
    top_langs = [k for k, _ in sorted(langs_raw.items(), key=lambda kv: kv[1], reverse=True)[:4]]

    runs = run_gh_json([
        "run", "list", "-R", repo,
        "--limit", "1",
        "--json", "workflowName,status,conclusion,createdAt",
    ]) or []
    latest_run = runs[0] if runs else {}

    topics = [t["name"] for t in (meta.get("repositoryTopics") or []) if t.get("name")]
    from_images = get_dockerfile_froms(repo)

    primary_lang = (meta.get("primaryLanguage") or {}).get("name") or "None"
    return {
        "asset_id": entry.get("asset_id", "-"),
        "product_group": entry.get("product_group", "-"),
        "product_line": entry.get("product_line", "-"),
        "repo": repo,
        "primary_language": primary_lang,
        "top_languages": ", ".join(top_langs) or "-",
        "dockerfile_from": ", ".join(from_images) or "-",
        "topics": ", ".join(topics[:6]) or "-",
        "is_archived": str(meta.get("isArchived", False)).lower(),
        "last_pushed_at": (meta.get("pushedAt") or "-")[:10],
        "latest_actions_workflow": latest_run.get("workflowName") or "-",
        "latest_actions_conclusion": latest_run.get("conclusion") or latest_run.get("status") or "-",
        "latest_actions_run_at": (latest_run.get("createdAt") or "-")[:10],
    }


def write_outputs(rows: list[dict[str, str]], csv_out: Path, md_out: Path) -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    fieldnames = list(rows[0].keys())
    with csv_out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)

    lines = [
        "# Backup Output: Portfolio Repo Inventory (`01-repo-inventory.py`)",
        "",
        "Captured live via `gh` CLI against public GitHub repositories listed in [`portfolio-repos.csv`](../portfolio-repos.csv).",
        "",
        "| Asset ID | Product Group | Repo | Primary Lang | Dockerfile `FROM` | Topics | Last Push | Latest GitHub Actions Run |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for r in rows:
        actions = (
            f"{r['latest_actions_workflow']} ({r['latest_actions_conclusion']}, {r['latest_actions_run_at']})"
            if r["latest_actions_workflow"] != "-"
            else "None"
        )
        lines.append(
            f"| {r['asset_id']} | {r['product_group']} | `{r['repo']}` | {r['primary_language']} "
            f"| `{r['dockerfile_from']}` | {r['topics']} | {r['last_pushed_at']} | {actions} |"
        )
    md_out.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Enrich repos with gh CLI signals")
    parser.add_argument("--input", type=Path, default=BASE_DIR / "portfolio-repos.csv")
    parser.add_argument("--org", help="Optional GitHub org to list repos from instead of CSV")
    parser.add_argument("--limit", type=int, default=8, help="Max repos when using --org")
    args = parser.parse_args()

    entries: list[dict[str, str]] = []
    if args.org:
        org_repos = run_gh_json([
            "repo", "list", args.org,
            "--limit", str(args.limit),
            "--json", "nameWithOwner",
        ]) or []
        for idx, item in enumerate(org_repos, start=1):
            entries.append({
                "asset_id": f"ORG-{idx:03d}",
                "product_group": args.org,
                "product_line": "GitHub Org Scan",
                "repo": item["nameWithOwner"],
            })
    else:
        with args.input.open(newline="", encoding="utf-8-sig") as f:
            entries = list(csv.DictReader(f))

    results: list[dict[str, str]] = []
    for entry in entries:
        print(f"Enriching {entry['repo']}...", file=sys.stderr)
        results.append(enrich_repo(entry))

    csv_out = OUT_DIR / "01-repo-inventory-output.csv"
    md_out = OUT_DIR / "01-repo-inventory-output.md"
    write_outputs(results, csv_out, md_out)
    print(f"Wrote {len(results)} rows to {csv_out} and {md_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
