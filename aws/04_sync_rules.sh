#!/usr/bin/env bash
# Publish CodeGuard rules (rules/*.yaml) and the rule-gaps log to S3.
#   aws/04_sync_rules.sh [path/to/rule-gaps.jsonl ...]
# Default: the rule-gaps logs shipped in out/, out-narrow/, out-mlflow/ (the gaps the existing rules were synthesized from).
set -euo pipefail
CALLER="$PWD"
cd "$(dirname "$0")"; source config.env
ROOT="$(cd .. && pwd)"
aws s3 sync "$ROOT/rules" "s3://$BUCKET/$RULES_PREFIX/rules/" --exclude "*" --include "*.yaml" --only-show-errors
GAPS=("$@"); [ ${#GAPS[@]} -eq 0 ] && GAPS=("$ROOT/out/rule-gaps.jsonl" "$ROOT/out-narrow/rule-gaps.jsonl" "$ROOT/out-mlflow/rule-gaps.jsonl")
for g in "${GAPS[@]}"; do
  [[ "$g" = /* ]] || g="$CALLER/$g"
  [ -f "$g" ] || { echo "skip (missing): $g"; continue; }
  aws s3 cp "$g" "s3://$BUCKET/$RULES_PREFIX/rule-gaps/$(basename "$(dirname "$g")")/rule-gaps.jsonl" --only-show-errors
done
aws s3 ls "s3://$BUCKET/$RULES_PREFIX/" --recursive --human-readable | sed 's/^/  /'
