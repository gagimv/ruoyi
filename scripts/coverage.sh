#!/usr/bin/env bash
# 生成通用核心覆盖率报告（plan.md 第7/10节）：需要 cargo-llvm-cov + llvm-tools-preview。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p coverage
if ! command -v cargo-llvm-cov >/dev/null 2>&1; then
  echo "cargo-llvm-cov 未安装：cargo install cargo-llvm-cov --locked" >&2
  exit 1
fi
cargo llvm-cov --workspace --all-targets --lcov --output-path coverage/lcov.info --summary-only 2>&1 | tee coverage/summary.txt

# 从 lcov.info 汇总真实行覆盖率（LH/LF），并执行只升不降基线门禁（COV_MIN_LINE_PCT 可覆盖）。
LH=$(awk -F: '/^LH:/{s+=$2} END {printf "%d", s+0}' coverage/lcov.info)
LF=$(awk -F: '/^LF:/{s+=$2} END {printf "%d", s+0}' coverage/lcov.info)
if [ "$LF" -gt 0 ]; then
  LINE_PCT=$(awk -v h="$LH" -v f="$LF" 'BEGIN { printf "%.2f", (h * 100.0) / f }')
else
  LINE_PCT="0.00"
fi
MIN_PCT="${COV_MIN_LINE_PCT:-0}"
echo "LINE_COVERAGE_PCT=$LINE_PCT ($LH/$LF)" | tee -a coverage/summary.txt
echo "COVERAGE_BASELINE_PCT=$MIN_PCT" | tee -a coverage/summary.txt
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Line coverage: ${LINE_PCT}% ($LH/$LF)"
    echo "Baseline gate (COV_MIN_LINE_PCT): ${MIN_PCT}%"
  } >> "$GITHUB_STEP_SUMMARY"
fi
awk -v actual="$LINE_PCT" -v min="$MIN_PCT" 'BEGIN {
  if ((actual + 0.0) < (min + 0.0)) {
    printf("Line coverage %.2f%% is below the non-regression floor %.2f%%\n", actual, min) > "/dev/stderr";
    exit 1
  }
}'
