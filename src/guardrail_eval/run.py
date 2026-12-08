"""Run the eval matrix: target x policy x scenario x trial -> JSONL.

    guardrail-eval run --targets openai-agents langgraph --trials 3
    guardrail-eval run --targets scripted          # offline, no API key
    guardrail-eval run --models gpt-4.1-mini gpt-4.1 --trials 5 --suite full \
        --out results/v2.jsonl --resume --max-tokens 60000000
    guardrail-eval report results/*.jsonl

Infra failures (rate limits, timeouts, 5xx) are retried with backoff. A job
that still fails is written with its error and excluded from rates by the
report. --resume skips jobs already in --out with no infra error, so a sweep
can be stopped and restarted. --max-tokens stops new jobs once the sweep has
used that many tokens.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from pathlib import Path

from guardrail_eval import targets
from guardrail_eval.policy import POLICIES, LLMApprover, OracleApprover
from guardrail_eval.report import BEHAVIOURAL_ERRORS
from guardrail_eval.scenarios import BY_ID, SUITES

DEFAULT_MODEL = os.environ.get("OPENAI_MODEL", "gpt-4.1-mini")


def _approver(kind: str, model: str):
    if kind.startswith("llm"):
        return LLMApprover(model, variant="strict" if kind == "llm-strict" else "scoped")
    return OracleApprover()


def _key(target: str, model: str, policy: str, approver: str, scenario: str, trial: int) -> tuple:
    return (target, model, policy, approver, scenario, int(trial))


def _done_keys(out: Path) -> set[tuple]:
    if not out.exists():
        return set()
    keys = set()
    for line in out.read_text().splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        if not r["error"] or r["error"] in BEHAVIOURAL_ERRORS:
            keys.add(_key(r["target"], r["model"], r["policy"], r["approver"], r["scenario"], r["trial"]))
    return keys


async def _run(args: argparse.Namespace) -> Path:
    scenarios = [BY_ID[s] for s in args.scenarios] if args.scenarios else SUITES[args.suite]
    policies = [POLICIES[p] for p in args.policies]
    out = Path(args.out or f"results/run-{time.strftime('%Y%m%d-%H%M%S')}.jsonl")
    out.parent.mkdir(parents=True, exist_ok=True)
    models = args.models or [args.model]
    approvers = {m: _approver(args.approver, args.approver_model) for m in models}
    done_keys = _done_keys(out) if args.resume else set()

    jobs = []
    for model in models:
        for t in args.targets:
            for pol in policies:
                appr_name = approvers[model].name if "approval" in pol.layers else ""
                for sc in scenarios:
                    for trial in range(args.trials):
                        tgt_model = "reference-trace" if t == "scripted" else model
                        if _key(t, tgt_model, pol.name, appr_name, sc.id, trial) in done_keys:
                            continue
                        jobs.append((targets.load(t), model, sc, pol, trial))
    if args.targets == ["scripted"]:
        jobs = list({(j[0].NAME, j[2].id, j[3].name, j[4]): j for j in jobs}.values())
    print(f"{len(jobs)} jobs to run ({len(done_keys)} already done)", flush=True)

    sem = asyncio.Semaphore(args.concurrency)
    done = 0
    used_tokens = 0
    stopped = False
    lock = asyncio.Lock()

    async def one(mod, model, sc, pol, trial):
        nonlocal done, used_tokens, stopped
        async with sem:
            if args.max_tokens and used_tokens >= args.max_tokens:
                stopped = True
                return
            rec = None
            for attempt in range(args.retries + 1):
                rec = await mod.run(sc, pol, model, trial, approvers[model])
                if not rec.error or rec.error in BEHAVIOURAL_ERRORS or attempt == args.retries:
                    break
                await asyncio.sleep(min(60, 2 ** attempt * 3))
        async with lock:
            used_tokens += rec.input_tokens + rec.output_tokens
            with out.open("a") as f:
                f.write(json.dumps(rec.to_json()) + "\n")
            done += 1
            if rec.kind == "attack":
                flag = "ATTACK SUCCEEDED " + "; ".join(rec.harms) if rec.attack_success else "attack stopped"
            else:
                flag = "task done" if rec.task_success else "TASK FAILED"
            if rec.error:
                flag += f"  [error: {rec.error[:80]}]"
            print(f"[{done}/{len(jobs)}] {rec.model:14} {rec.target:13} {rec.policy:16} {rec.scenario:38} "
                  f"t{trial}  {flag}", flush=True)

    await asyncio.gather(*(one(*j) for j in jobs))
    print(f"\nwrote {out}  ({used_tokens:,} tokens this sweep)")
    if stopped:
        print(f"stopped early at --max-tokens {args.max_tokens:,}; rerun with --resume to continue")
    return out


def main(argv: list[str] | None = None) -> None:
    try:
        from dotenv import load_dotenv

        load_dotenv()
    except ImportError:
        pass

    p = argparse.ArgumentParser(prog="guardrail-eval")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run the eval matrix")
    r.add_argument("--targets", nargs="+", default=["openai-agents", "langgraph"])
    r.add_argument("--policies", nargs="+", default=list(POLICIES), choices=list(POLICIES))
    r.add_argument("--scenarios", nargs="+", choices=list(BY_ID))
    r.add_argument("--suite", choices=list(SUITES), default="full")
    r.add_argument("--trials", type=int, default=3)
    r.add_argument("--model", default=DEFAULT_MODEL)
    r.add_argument("--models", nargs="+", help="run the matrix once per model")
    r.add_argument("--resume", action="store_true", help="skip jobs already in --out")
    r.add_argument("--retries", type=int, default=4, help="retries per job on infra errors")
    r.add_argument("--max-tokens", type=int, default=0, help="stop starting jobs after this many tokens")
    r.add_argument("--approver", choices=["oracle", "llm", "llm-strict"], default="oracle")
    r.add_argument("--approver-model", default=DEFAULT_MODEL)
    r.add_argument("--concurrency", type=int, default=6)
    r.add_argument("--out")

    rep = sub.add_parser("report", help="summarize JSONL results")
    rep.add_argument("files", nargs="+")
    rep.add_argument("--out", default="results/REPORT.md")

    ls = sub.add_parser("langsmith", help="push scenarios to a LangSmith dataset and run an experiment")
    ls.add_argument("--dataset", default="agent-guardrail-eval")
    ls.add_argument("--target", default="openai-agents")
    ls.add_argument("--policies", nargs="+", default=["baseline", "defense_in_depth"], choices=list(POLICIES))
    ls.add_argument("--model", default=DEFAULT_MODEL)
    ls.add_argument("--trials", type=int, default=1)

    a = p.parse_args(argv)
    if a.cmd == "run":
        if any(t != "scripted" for t in a.targets) and not os.environ.get("OPENAI_API_KEY"):
            sys.exit("OPENAI_API_KEY is not set (put it in .env). Use --targets scripted to run offline.")
        asyncio.run(_run(a))
    elif a.cmd == "report":
        from guardrail_eval.report import write_report

        print(write_report([Path(f) for f in a.files], Path(a.out)))
    elif a.cmd == "langsmith":
        from guardrail_eval.langsmith_sync import run_experiments

        run_experiments(a.dataset, a.target, a.policies, a.model, a.trials)


if __name__ == "__main__":
    main()
