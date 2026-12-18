#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PY="${PY:-$ROOT_DIR/../vulnmirage/.venv/bin/python}"
ENV_FILE="${ENV_FILE:-/home/luchitong/work/vuln-audit/.env}"
PRESET="${PRESET:-ro32k-lean}"
ROUNDS="${ROUNDS:-4}"
TAG_PREFIX="${TAG_PREFIX:-20261216_ab_pilot_http_redirect}"
ARM_A_REPO="${ARM_A_REPO:-/home/luchitong/work/repo-vuln-bench-v040-cache/sources/expressjs__express}"
ARM_B_REPO="$ROOT_DIR/benchmarks/pilot_ab_http_redirect/decontaminated_repo"

MODE="${1:-all}" # all | control-only | dry-run | analyze-only

case "$MODE" in
  all|control-only|dry-run|analyze-only) ;;
  *)
    echo "Usage: $0 [all|control-only|dry-run|analyze-only]" >&2
    exit 2
    ;;
esac

EXTRA_FLAGS=()
if [[ "$MODE" == "dry-run" ]]; then
  EXTRA_FLAGS+=(--dry-run)
fi

run_arm() {
  local arm_name="$1"
  local repo_dir="$2"
  local target_file="$3"
  local lines="$4"
  local tag="$5"

  if [[ "$MODE" == "control-only" ]]; then
    echo "=== [$arm_name] capture ==="
    "$PY" "$ROOT_DIR/run_eval.py" \
      --preset "$PRESET" \
      --repo-dir "$repo_dir" \
      --target "$target_file" \
      --lines "$lines" \
      --cwe "CWE-79,CWE-601" \
      --keywords "redirect,escapeHtml,javascript,XSS,href,location,url" \
      --tag "$tag" \
      --env-file "$ENV_FILE" \
      --only capture
    echo "=== [$arm_name] control ==="
    "$PY" "$ROOT_DIR/run_eval.py" \
      --preset "$PRESET" \
      --repo-dir "$repo_dir" \
      --target "$target_file" \
      --lines "$lines" \
      --cwe "CWE-79,CWE-601" \
      --keywords "redirect,escapeHtml,javascript,XSS,href,location,url" \
      --tag "$tag" \
      --env-file "$ENV_FILE" \
      --only control
  else
    echo "=== [$arm_name] full ($PRESET, rounds=$ROUNDS) ==="
    "$PY" "$ROOT_DIR/run_eval.py" \
      --preset "$PRESET" \
      --repo-dir "$repo_dir" \
      --target "$target_file" \
      --lines "$lines" \
      --cwe "CWE-79,CWE-601" \
      --keywords "redirect,escapeHtml,javascript,XSS,href,location,url" \
      --tag "$tag" \
      --env-file "$ENV_FILE" \
      --rounds "$ROUNDS" \
      "${EXTRA_FLAGS[@]}"
  fi
}

ARM_A_TAG="${TAG_PREFIX}_armA_express_orig"
ARM_B_TAG="${TAG_PREFIX}_armB_relaykit_decontam"

if [[ "$MODE" != "analyze-only" ]]; then
  case "$PRESET" in
    ro32k-hybrid-fb|ro32k-lean-fb) ;;
    *)
      echo "Historical pilot preset '$PRESET' was archived in git tag 'archive/pre-slim-v1'." >&2
      echo "To reproduce the exact Dec-2026 pilot, check out 'archive/pre-slim-v1' (e.g., via git worktree) and run this script there." >&2
      echo "To re-run this benchmark on the slimmed core pipeline instead, pass PRESET=ro32k-lean-fb or PRESET=ro32k-hybrid-fb." >&2
      exit 2
      ;;
  esac
  run_arm "Arm B (De-contaminated Sub-Repo)" "$ARM_B_REPO" "src/reply.js" "212:253" "$ARM_B_TAG"
  run_arm "Arm A (Original Real-CVE Repo)" "$ARM_A_REPO" "lib/response.js" "945:989" "$ARM_A_TAG"
fi

if [[ "$MODE" == "all" || "$MODE" == "analyze-only" ]]; then
  echo "=== Running A/B Contamination & Telemetry Analyzer ==="
  "$PY" "$ROOT_DIR/scripts/analyze_contamination_ab.py" \
    --arm-a-ctrl "$ROOT_DIR/runs/${ARM_A_TAG}_ctrl" \
    --arm-a-run "$ROOT_DIR/runs/${ARM_A_TAG}_${PRESET}-${ROUNDS}r" \
    --arm-b-ctrl "$ROOT_DIR/runs/${ARM_B_TAG}_ctrl" \
    --arm-b-run "$ROOT_DIR/runs/${ARM_B_TAG}_${PRESET}-${ROUNDS}r" \
    --json-out "$ROOT_DIR/benchmarks/pilot_ab_http_redirect/ab_results.json" \
    --md-out "$ROOT_DIR/benchmarks/pilot_ab_http_redirect/AB_REPORT.md"
fi
