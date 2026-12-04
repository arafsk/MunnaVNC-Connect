#!/usr/bin/env bash
# Phase 0 documentation gate.
# Run from anywhere: bash scripts/check-phase0-docs.sh
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

fail=0
ok()  { printf 'ok   %s\n' "$*"; }
bad() { printf 'FAIL %s\n' "$*" >&2; fail=1; }

# 1. Required planning artifacts.
required=(
  AGENTS.md
  README.md
  LICENSE
  docs/REQUIREMENTS.md
  docs/ROADMAP.md
  docs/PROTOCOL.md
  docs/LOGGING.md
  docs/TEST_STRATEGY.md
  docs/PHASE0_PLAN.md
  docs/github-issues-phase0.md
  security/THREAT_MODEL.md
  security/THREAT_MODEL_AMENDMENTS.md
  security/SECURITY_LIMITATIONS.md
  security/ACCEPTANCE_CRITERIA_PHASE1.md
  architecture/adr/README.md
)
for f in "${required[@]}"; do
  if [ -s "$f" ]; then ok "required file: $f"; else bad "missing or empty: $f"; fi
done

# 2. ADR structure and index coverage.
adr_count=0
declare -A seen_numbers=()
for f in architecture/adr/[0-9][0-9][0-9][0-9]-*.md; do
  [ -e "$f" ] || continue
  adr_count=$((adr_count + 1))
  base="$(basename "$f")"
  num="${base%%-*}"

  if [ -n "${seen_numbers[$num]:-}" ]; then
    bad "duplicate ADR number $num: ${seen_numbers[$num]} and $base"
  else
    seen_numbers[$num]="$base"
  fi

  grep -qE '^- Status: (Proposed|Accepted|Superseded|Rejected)$' "$f" \
    || bad "$base: missing or invalid Status line"
  grep -qE '^- Date: [0-9]{4}-[0-9]{2}-[0-9]{2}$' "$f" \
    || bad "$base: missing or invalid Date line"
  for heading in '## Context' '## Decision' '## Consequences'; do
    grep -qF "$heading" "$f" || bad "$base: missing $heading"
  done
  grep -qF "$base" architecture/adr/README.md \
    || bad "$base: not listed in architecture/adr/README.md"
done

if [ "$adr_count" -ge 10 ]; then
  ok "ADR count: $adr_count"
else
  bad "expected at least 10 ADRs, found $adr_count"
fi

# 3. Phase 0 approval must be recorded for every ADR.
proposed_count=$( (grep -RIl --include='*.md' '^- Status: Proposed' architecture/adr 2>/dev/null || true) | wc -l | tr -d ' ')
if [ "$proposed_count" -ne 0 ]; then
  bad "$proposed_count ADR(s) still Proposed after Phase 0 approval"
else
  ok "all ADRs are Accepted"
fi

# 4. Every referenced ADR number must exist.
missing_refs=0
while read -r num; do
  [ -n "$num" ] || continue
  if ! ls architecture/adr/"${num}"-*.md >/dev/null 2>&1; then
    bad "referenced ADR ${num} has no file"
    missing_refs=$((missing_refs + 1))
  fi
done < <(grep -RhoE 'ADR [0-9]{4}' --include='*.md' . 2>/dev/null \
  | awk '{print $2}' | sort -u)
[ "$missing_refs" -eq 0 ] && ok "all referenced ADR numbers exist"

# 5. No private key material or obvious literal credentials.
if grep -RInE -- '-----BEGIN [A-Z ]*PRIVATE KEY-----' \
  --exclude-dir=.git . >/dev/null 2>&1; then
  bad "private key material found in the repository"
else
  ok "no private key blocks found"
fi

if grep -RInE -- '(password|secret|token)[[:space:]]*=[[:space:]]*"[^"]{8,}"' \
  --include='*.md' --include='*.sh' --exclude-dir=.git . >/dev/null 2>&1; then
  bad "possible literal credential assignment found"
else
  ok "no obvious literal credential assignments"
fi

# 6. Documentation hygiene. Check untracked files too, which `git diff`
# does not see before they are staged.
if grep -RInE '[[:blank:]]+$' --include='*.md' --include='*.sh' \
  --exclude-dir=.git . >/dev/null 2>&1; then
  bad "trailing whitespace found in a markdown or shell file"
else
  ok "no trailing whitespace in markdown or shell files"
fi

if grep -RInP '\t' --include='*.md' --exclude-dir=.git . >/dev/null 2>&1; then
  bad "literal tab found in a markdown file"
else
  ok "no literal tabs in markdown files"
fi

if git diff --check >/dev/null 2>&1; then
  ok "git diff --check (tracked whitespace errors)"
else
  bad "git diff --check reported whitespace errors"
fi

echo
if [ "$fail" -ne 0 ]; then
  echo "Phase 0 docs check: FAILED"
  exit 1
fi
echo "Phase 0 docs check: PASSED"
