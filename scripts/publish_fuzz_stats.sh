#!/usr/bin/env bash
# publish_fuzz_stats.sh -- Daily non-interactive publisher for fuzzing stats -> GitHub Pages.
#
# Uses an isolated clone in $PUBLISH_DIR (never mutating the live fuzz/node working copy),
# runs scripts/sync_fuzz_docs.py, validates zero privacy leaks / broken links, and pushes
# a single clean commit to GitHub `main` only when total executions increased.
set -euo pipefail

STATS_FILE="${1:-fuzz/fuzz_stats.json}"
ARM64_STATS_FILE="${2:-$(dirname "$STATS_FILE")/fuzz_stats_arm64.json}"
REPO_URL="${REPO_URL:-https://github.com/BobClawblaw/bitcoinmachinecode.git}"
PUBLISH_DIR="${PUBLISH_DIR:-/var/tmp/bmc-fuzz-publish}"
GIT_AUTHOR_NAME="${GIT_AUTHOR_NAME:-BobClawblaw}"
GIT_AUTHOR_EMAIL="${GIT_AUTHOR_EMAIL:-288991054+BobClawblaw@users.noreply.github.com}"

if [ ! -f "$STATS_FILE" ]; then
  echo "[fuzz-publish] stats file not found: $STATS_FILE" >&2
  exit 1
fi

# Configure non-interactive git credential helper via gh CLI if present
if command -v gh >/dev/null 2>&1; then
  gh auth setup-git >/dev/null 2>&1 || true
fi

if [ ! -d "$PUBLISH_DIR/.git" ]; then
  rm -rf "$PUBLISH_DIR"
  git clone --depth 1 --branch main "$REPO_URL" "$PUBLISH_DIR"
fi

cd "$PUBLISH_DIR"
git fetch origin main --depth 1
git reset --hard origin/main
git clean -fd

# Guard: publish if combined live (x86-64 + optional macOS ARM64) total_execs exceeds published
PREV_EXECS=0
if [ -f site/assets/fuzz_stats.json ]; then
  PREV_EXECS=$(python3 -c 'import json; d=json.load(open("site/assets/fuzz_stats.json")); print(d.get("totals",{}).get("total_execs", 0))' 2>/dev/null || echo 0)
fi
LIVE_X86=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(sum(int(v.get("total_execs",0)) for v in d.get("targets",{}).values()))' "$STATS_FILE")
LIVE_ARM64=0
ARM64_ARGS=()
if [ -n "$ARM64_STATS_FILE" ] && [ -f "$ARM64_STATS_FILE" ]; then
  LIVE_ARM64=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(sum(int(v.get("total_execs",0)) for v in d.get("targets",{}).values()))' "$ARM64_STATS_FILE" 2>/dev/null || echo 0)
  ARM64_ARGS=(--arm64-stats "$ARM64_STATS_FILE")
fi
LIVE_EXECS=$((LIVE_X86 + LIVE_ARM64))

if [ "$LIVE_EXECS" -le "$PREV_EXECS" ]; then
  echo "[fuzz-publish] no increase (live=$LIVE_EXECS <= published=$PREV_EXECS); skipping"
  exit 0
fi

python3 scripts/sync_fuzz_docs.py --stats "$STATS_FILE" "${ARM64_ARGS[@]}"

if git diff --quiet && [ -z "$(git ls-files --others --exclude-standard)" ]; then
  echo "[fuzz-publish] working tree unchanged; skipping"
  exit 0
fi

SHORT_TOTAL=$(python3 -c 'import json; d=json.load(open("site/assets/fuzz_stats.json")); print(d["totals"]["total_short"])')
SHORT_DIFF=$(python3 -c 'import json; d=json.load(open("site/assets/fuzz_stats.json")); print(d["totals"]["diff_short"])')
SHORT_ARM64=$(python3 -c 'import json; d=json.load(open("site/assets/fuzz_stats.json")); print(d["totals"].get("arm64_short","0"))')
SLICES=$(python3 -c 'import json; d=json.load(open("site/assets/fuzz_stats.json")); print(d["totals"]["total_slices"])')

ARM_MSG=""
if [ "$SHORT_ARM64" != "0" ]; then
  ARM_MSG=", ${SHORT_ARM64} macOS ARM64"
fi

git add docs/audits/FUZZING_ATTESTATION.md site/assets/fuzz_stats.json site/fuzzing.html site/index.html site/assessment.html site/security-audit.html README.md
GIT_AUTHOR_NAME="$GIT_AUTHOR_NAME" \
GIT_AUTHOR_EMAIL="$GIT_AUTHOR_EMAIL" \
GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" \
GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL" \
  git commit -m "fuzz: daily attestation refresh (${SHORT_TOTAL} execs${ARM_MSG}, ${SHORT_DIFF} Core diff, ${SLICES} slices)"

git pull --rebase origin main
git push origin main
echo "[fuzz-publish] pushed daily refresh: ${SHORT_TOTAL} execs (${SHORT_DIFF} Core diff${ARM_MSG}, ${SLICES} slices)"
