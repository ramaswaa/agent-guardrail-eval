#!/usr/bin/env bash
# Small, traced run for LangSmith screenshots (not the benchmark): one trial of
# the full suite per policy, as side-by-side LangSmith experiments, with every
# run traced (LangGraph graph view + tool calls + guardrail blocks/approvals).
# Needs LANGSMITH_API_KEY in .env. ~230 runs per target on gpt-4.1-mini.
#
#   scripts/run_langsmith.sh                 # langgraph target
#   scripts/run_langsmith.sh openai-agents
set -euo pipefail
cd "$(dirname "$0")/.."
source .venv/bin/activate
TARGET="${1:-langgraph}"
export LANGSMITH_TRACING=true
export LANGSMITH_PROJECT="${LANGSMITH_PROJECT:-agent-guardrail-eval-v2}"
python -c 'from dotenv import load_dotenv; load_dotenv(".env"); import os,sys; os.environ.get("LANGSMITH_API_KEY") or sys.exit("LANGSMITH_API_KEY missing in .env")'
guardrail-eval langsmith --dataset agent-guardrail-eval-v2 --target "$TARGET" \
  --policies baseline egress_dlp provenance defense_in_depth --model gpt-4.1-mini --trials 1
