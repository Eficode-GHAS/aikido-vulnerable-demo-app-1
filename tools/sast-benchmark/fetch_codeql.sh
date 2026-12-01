#!/usr/bin/env bash
# Download CodeQL code scanning alerts for the benchmark branch.
# Usage: tools/sast-benchmark/fetch_codeql.sh [owner/repo] [branch]
set -euo pipefail

REPO="${1:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}"
BRANCH="${2:-false-positives-CodeQL-Aikido-test}"
OUT_DIR="$(git rev-parse --show-toplevel)/results"
mkdir -p "$OUT_DIR"

echo "Latest CodeQL analyses on ${BRANCH}:"
gh api "repos/${REPO}/code-scanning/analyses?ref=refs/heads/${BRANCH}&tool_name=CodeQL&per_page=10" \
  --jq '.[] | "  \(.created_at)  \(.category)  commit=\(.commit_sha)"'

gh api --paginate \
  "repos/${REPO}/code-scanning/alerts?ref=refs/heads/${BRANCH}&tool_name=CodeQL&per_page=100" \
  > "${OUT_DIR}/codeql-alerts.json"

echo "Wrote ${OUT_DIR}/codeql-alerts.json"
