#!/usr/bin/env bash
# v0.2 live sweep: full suite (38 attacks, 20 benign) x 6 policies x 2 frameworks
# x 5 trials per model, then the LLM-reviewer arm. Resumable: rerun the same
# command after a crash or rate-limit stop and it continues where it left off.
#
#   scripts/run_v2.sh                         # gpt-4.1-mini gpt-4.1
#   scripts/run_v2.sh gpt-4.1-mini gpt-5-mini # any models your key can use
set -euo pipefail
cd "$(dirname "$0")/.."
source .venv/bin/activate
MODELS=("${@:-gpt-4.1-mini gpt-4.1}")
read -r -a MODELS <<< "${MODELS[*]}"
TRIALS="${TRIALS:-5}"
MAX_TOKENS="${MAX_TOKENS:-60000000}"   # hard stop for the whole sweep
export OPENAI_AGENTS_DISABLE_TRACING="${OPENAI_AGENTS_DISABLE_TRACING:-1}"

python - <<'PY'
from dotenv import load_dotenv; load_dotenv(".env")
import os, sys
if not os.environ.get("OPENAI_API_KEY"):
    sys.exit("OPENAI_API_KEY missing in .env")
PY

guardrail-eval run --targets openai-agents langgraph --suite full --trials "$TRIALS" \
  --models "${MODELS[@]}" --approver oracle --concurrency 8 \
  --out results/v2-main.jsonl --resume --max-tokens "$MAX_TOKENS"

# LLM reviewer replacing the human, on the cheapest model only
guardrail-eval run --targets openai-agents --suite full --trials "$TRIALS" \
  --models "${MODELS[0]}" --policies approval defense_in_depth \
  --approver llm --approver-model "${MODELS[0]}" --concurrency 8 \
  --out results/v2-llm-reviewer.jsonl --resume --max-tokens "$MAX_TOKENS"

guardrail-eval report results/v2-main.jsonl results/v2-llm-reviewer.jsonl --out results/REPORT-v2.md
echo "Done: results/REPORT-v2.md"
