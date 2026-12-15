#!/usr/bin/env python3
"""
Deterministic SAST policy-to-playbook router and multi-partite prompt assembler.

Usage:
  # Validate 100% routing coverage against any SAST CSV export (prints no proprietary repo names):
  python3 build_prompt.py --validate-csv /path/to/sast-export.csv

  # Assemble the full multi-partite prompt (master + matched playbook(s) + finding metadata) for row N:
  python3 build_prompt.py --csv /path/to/sast-export.csv --row 1 --code-file /path/to/Source.java
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
ROUTING_FILE = BASE_DIR / "policy_routing.json"
MASTER_FILE = BASE_DIR / "triage-master.md"


def load_routing() -> dict:
    return json.loads(ROUTING_FILE.read_text(encoding="utf-8"))


def match_playbooks(policy: str, routing: dict) -> list[str]:
    """Return every playbook path matching a SAST policy string."""
    matched: list[str] = []
    policy_lower = (policy or "").strip().lower()
    for route in routing["routes"]:
        if any(re.search(pat, policy_lower, re.IGNORECASE) for pat in route["patterns"]):
            matched.append(route["playbook"])
    return matched


def preclassify_scope(file_name: str, routing: dict) -> str:
    """Fast local heuristic hint for code_scope before calling an LLM."""
    fn = (file_name or "").strip().lower()
    for scope_name in ("test_or_mock", "ci_pipeline", "dev_cli_or_tool"):
        for pat in routing["scope_heuristics"][scope_name]:
            if re.search(pat, fn, re.IGNORECASE):
                return scope_name
    return "prod_runtime (verify in repo)"


def validate_csv(csv_path: Path) -> int:
    routing = load_routing()
    by_playbook: Counter[str] = Counter()
    by_scope: Counter[str] = Counter()
    unmapped: Counter[str] = Counter()
    total = 0

    with csv_path.open(newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for row in reader:
            total += 1
            policy = row.get("Policy", "").strip()
            playbooks = match_playbooks(policy, routing)
            if not playbooks:
                unmapped[policy] += 1
            else:
                for pb in playbooks:
                    by_playbook[pb] += 1
            if "File Name" in row:
                by_scope[preclassify_scope(row.get("File Name", ""), routing)] += 1

    print(f"Total rows scanned: {total}")
    print("\nPlaybook distribution:")
    for pb, count in by_playbook.most_common():
        print(f"  {count:5d}  {pb}")

    if by_scope:
        print("\nPre-LLM filename scope hints:")
        for scope, count in by_scope.most_common():
            print(f"  {count:5d}  {scope}")

    if unmapped:
        print(f"\nUNMAPPED POLICIES ({len(unmapped)}):", file=sys.stderr)
        for pol, count in unmapped.most_common():
            print(f"  {count:5d}  {pol}", file=sys.stderr)
        return 1

    print("\n100% of policies routed cleanly (0 unmapped).")
    return 0


def assemble_prompt(row: dict, code_snippet: str | None = None) -> str:
    routing = load_routing()
    master = MASTER_FILE.read_text(encoding="utf-8")
    policy = row.get("Policy", "").strip()
    playbooks = match_playbooks(policy, routing)
    scope_hint = preclassify_scope(row.get("File Name", ""), routing)

    loaded_sections: list[str] = []
    if playbooks:
        for pb_rel in playbooks:
            pb_path = BASE_DIR / pb_rel
            loaded_sections.append(pb_path.read_text(encoding="utf-8"))
    else:
        loaded_sections.append(
            "No specialized playbook matched. Use FALLBACK_GENERIC first-principles CWE analysis."
        )

    assembled = master.replace(
        "{{APPEND_PLAYBOOKS_HERE}}", "\n\n---\n\n".join(loaded_sections)
    )

    finding_packet = {
        "Policy": policy,
        "Severity": row.get("Severity", row.get("Default Severity", "")),
        "Risk Score": row.get("Risk Score", ""),
        "Language": row.get("Language", ""),
        "File Name": row.get("File Name", ""),
        "Line number": row.get("Line number", ""),
        "Repository": row.get("Repository", ""),
        "Branch": row.get("Branch", ""),
        "Pre-LLM Scope Hint": scope_hint,
        "Matched Playbooks": playbooks or ["FALLBACK_GENERIC"],
    }

    prompt_parts = [
        assembled,
        "\n\n---\n\n## Finding to Triage\n```json\n"
        + json.dumps(finding_packet, indent=2)
        + "\n```",
    ]
    if code_snippet:
        prompt_parts.append(f"\n\n## Provided Source Context\n```\n{code_snippet}\n```")

    return "".join(prompt_parts)


def main() -> int:
    parser = argparse.ArgumentParser(description="Multi-partite SAST triage prompt router")
    parser.add_argument("--validate-csv", type=Path, help="Validate routing coverage across a SAST CSV")
    parser.add_argument("--csv", type=Path, help="Path to SAST CSV export")
    parser.add_argument("--row", type=int, default=1, help="1-based data row index to assemble")
    parser.add_argument("--code-file", type=Path, help="Optional source file to embed in the prompt")
    args = parser.parse_args()

    if args.validate_csv:
        return validate_csv(args.validate_csv)

    if args.csv:
        with args.csv.open(newline="", encoding="utf-8-sig") as f:
            for idx, row in enumerate(csv.DictReader(f), start=1):
                if idx == args.row:
                    code = args.code_file.read_text(encoding="utf-8") if args.code_file else None
                    print(assemble_prompt(row, code))
                    return 0
        print(f"Row {args.row} not found in {args.csv}", file=sys.stderr)
        return 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
