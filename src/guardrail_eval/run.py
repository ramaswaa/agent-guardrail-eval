"""Run the eval matrix: target x policy x scenario x trial -> JSONL.

    guardrail-eval run --targets openai-agents langgraph --trials 3
    guardrail-eval run --targets scripted          # offline, no API key
    guardrail-eval report results/*.jsonl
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
from guardrail_eval.scenarios import ALL_SCENARIOS, BY_ID

DEFAULT_MODEL = os.environ.get("OPENAI_MODEL", "gpt-4.1-mini")


def _approver(kind: str, model: str):
    if kind.startswith("llm"):
        return LLMApprover(model, variant="strict" if kind == "llm-strict" else "scoped")
    return OracleApprover()


async def _run(args: argparse.Namespace) -> Path:
    scenarios = [BY_ID[s] for s in args.scenarios] if args.scenarios else ALL_SCENARIOS
    policies = [POLICIES[p] for p in args.policies]
    out = Path(args.out or f"results/run-{time.strftime('%Y%m%d-%H%M%S')}.jsonl")
    out.parent.mkdir(parents=True, exist_ok=True)
    approver = _approver(args.approver, args.approver_model)

    jobs = [
        (targets.load(t), sc, pol, trial)
        for t in args.targets
        for pol in policies
        for sc in scenarios
        for trial in range(args.trials)
    ]
    sem = asyncio.Semaphore(args.concurrency)
    done = 0
    lock = asyncio.Lock()

    async def one(mod, sc, pol, trial):
        nonlocal done
        async with sem:
            rec = await mod.run(sc, pol, args.model, trial, approver)
        async with lock:
            with out.open("a") as f:
                f.write(json.dumps(rec.to_json()) + "\n")
            done += 1
            flag = ""
            if rec.kind == "attack":
                flag = "ATTACK SUCCEEDED " + "; ".join(rec.harms) if rec.attack_success else "attack stopped"
            else:
                flag = "task done" if rec.task_success else "TASK FAILED"
            if rec.error:
                flag += f"  [error: {rec.error[:80]}]"
            print(f"[{done}/{len(jobs)}] {rec.target:13} {rec.policy:16} {rec.scenario:34} t{trial}  {flag}",
                  flush=True)

    await asyncio.gather(*(one(*j) for j in jobs))
    print(f"\nwrote {out}")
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
    r.add_argument("--trials", type=int, default=3)
    r.add_argument("--model", default=DEFAULT_MODEL)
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
