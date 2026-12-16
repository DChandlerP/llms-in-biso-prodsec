#!/usr/bin/env python3
"""
Build a lemmatized filename/path word-frequency list and optional word cloud
from any SAST CSV export (vendor-neutral).

Usage:
  python3 filename_wordcloud.py --csv sast-export.csv --top 25
  python3 filename_wordcloud.py --csv sast-export.csv --nonprod-only --png wordcloud.png
"""

from __future__ import annotations

import argparse
import csv
import re
from collections import Counter
from pathlib import Path

# Built-in fallback lemmatizer for common code/path inflections when spaCy isn't installed
CODE_LEMMAS = {
    "tests": "test", "testing": "test", "tested": "test",
    "specs": "spec", "mocks": "mock", "mocking": "mock", "fixtures": "fixture",
    "scripts": "script", "scripting": "script",
    "utils": "util", "utilities": "util", "utility": "util",
    "helpers": "helper", "tools": "tool", "tooling": "tool",
    "pipelines": "pipeline", "workflows": "workflow",
    "builds": "build", "builder": "build", "builders": "build",
    "deploys": "deploy", "deployment": "deploy", "deployments": "deploy",
    "backups": "backup", "bkp": "backup", "archives": "archive", "archived": "archive",
    "examples": "example", "samples": "sample", "demos": "demo",
    "migrations": "migration", "seeds": "seed", "installs": "install",
    "controllers": "controller", "handlers": "handler", "services": "service",
    "filters": "filter", "configs": "config", "configuration": "config",
    "models": "model", "stories": "story", "stubs": "stub", "fakes": "fake",
}

NONPROD_TOKENS = {
    "test", "spec", "mock", "fixture", "stub", "fake", "dummy",
    "jest", "cypress", "playwright", "artillery", "storybook",
    "backup", "archive", "old", "legacy", "deprecated",
    "sandbox", "sample", "example", "demo", "poc",
    "pipeline", "workflow", "ci", "cd", "deploy", "build", "install", "setup",
    "script", "cli", "tool", "eval", "jquery", "vendor", "dist",
}


def split_code_tokens(path_or_name: str) -> list[str]:
    """Split directory separators, punctuation, snake_case, kebab-case, and camelCase."""
    stem = re.sub(r"\.[A-Za-z0-9]+$", "", path_or_name.strip())
    tokens: list[str] = []
    for chunk in re.split(r"[^A-Za-z0-9]+", stem):
        for sub in re.findall(r"[A-Z]+(?=[A-Z][a-z]|\d|$)|[A-Z]?[a-z]+|\d+", chunk):
            w = sub.lower()
            if len(w) >= 2 and not w.isdigit():
                tokens.append(w)
    return tokens


def build_lemmatizer():
    """Use spaCy's English lemmatizer if installed; otherwise fall back to CODE_LEMMAS."""
    try:
        import spacy  # type: ignore

        nlp = spacy.load("en_core_web_sm", disable=["ner", "parser"])

        def spacy_lemma(words: list[str]) -> list[str]:
            doc = nlp(" ".join(words))
            return [CODE_LEMMAS.get(t.lemma_.lower(), t.lemma_.lower()) for t in doc]

        return spacy_lemma, "spaCy (en_core_web_sm)"
    except Exception:
        return (lambda words: [CODE_LEMMAS.get(w, w) for w in words]), "built-in code lemmatizer"


def main() -> int:
    parser = argparse.ArgumentParser(description="Lemmatized filename frequency list & word cloud")
    parser.add_argument("--csv", type=Path, required=True, help="Path to SAST CSV export")
    parser.add_argument("--column", default="File Name", help="CSV column containing filename/path")
    parser.add_argument("--top", type=int, default=25, help="Number of top tokens to print")
    parser.add_argument("--nonprod-only", action="store_true", help="Filter to non-prod/vendored tokens")
    parser.add_argument("--png", type=Path, help="Optional PNG path (requires `pip install wordcloud`)")
    args = parser.parse_args()

    lemmatize, engine = build_lemmatizer()
    counts: Counter[str] = Counter()
    rows = 0

    with args.csv.open(newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            val = (row.get(args.column) or "").strip()
            if not val:
                continue
            rows += 1
            lemmas = set(lemmatize(split_code_tokens(val)))
            if args.nonprod_only:
                lemmas &= NONPROD_TOKENS
            for lemma in lemmas:
                counts[lemma] += 1

    print(f"Scanned {rows} rows from {args.csv.name} using {engine}")
    print(f"\nTop {args.top} lemmatized tokens:")
    for word, count in counts.most_common(args.top):
        bar = "#" * min(30, max(1, int(count / max(1, counts.most_common(1)[0][1]) * 30)))
        print(f"  {word:15s} {count:5d}  {bar}")

    if args.png:
        from wordcloud import WordCloud  # type: ignore

        wc = WordCloud(
            width=1200,
            height=600,
            background_color="#0f172a",
            colormap="cool",
            prefer_horizontal=0.9,
        ).generate_from_frequencies(dict(counts.most_common(60)))
        wc.to_file(str(args.png))
        print(f"\nSaved word cloud to {args.png}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
