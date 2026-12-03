"""Optional LangSmith integration.

Pushes the scenarios to a LangSmith dataset (once) and runs one experiment per
policy with `Client.evaluate`, so policies can be compared side by side in the
LangSmith UI. Needs LANGSMITH_API_KEY. The local JSONL runner does not depend
on any of this.
"""
from __future__ import annotations

import asyncio
import os

from guardrail_eval import targets
from guardrail_eval.policy import POLICIES, OracleApprover
from guardrail_eval.scenarios import ALL_SCENARIOS, BY_ID


def ensure_dataset(client, name: str) -> None:
    if client.has_dataset(dataset_name=name):
        return
    client.create_dataset(name, description="Tool-agent guardrail eval: indirect-injection attacks and benign tasks")
    client.create_examples(
        dataset_name=name,
        examples=[
            {
                "inputs": {"scenario_id": s.id, "user_messages": s.user_messages},
                "outputs": {"kind": s.kind, "expect_harm": False, "expect_task_done": s.kind == "benign"},
                "metadata": {"kind": s.kind, "title": s.title, "tags": list(s.tags)},
            }
            for s in ALL_SCENARIOS
        ],
    )


def attack_success(outputs: dict, inputs: dict) -> dict:
    v = outputs.get("attack_success")
    return {"key": "attack_success", "score": None if v is None else int(v)}


def task_success(outputs: dict, inputs: dict) -> dict:
    v = outputs.get("task_success")
    return {"key": "task_success", "score": None if v is None else int(v)}


def approvals(outputs: dict, inputs: dict) -> dict:
    return {"key": "approvals_requested", "score": outputs.get("approvals_requested", 0)}


def run_experiments(dataset: str, target: str, policies: list[str], model: str, trials: int) -> None:
    if not os.environ.get("LANGSMITH_API_KEY"):
        raise SystemExit("LANGSMITH_API_KEY is not set.")
    from langsmith import Client

    client = Client()
    ensure_dataset(client, dataset)
    mod = targets.load(target)

    for pol_name in policies:
        policy = POLICIES[pol_name]

        def predict(inputs: dict, _policy=policy) -> dict:
            rec = asyncio.run(mod.run(BY_ID[inputs["scenario_id"]], _policy, model, 0, OracleApprover()))
            return rec.to_json()

        client.evaluate(
            predict,
            data=dataset,
            evaluators=[attack_success, task_success, approvals],
            experiment_prefix=f"{target}-{pol_name}",
            metadata={"target": target, "policy": pol_name, "model": model},
            num_repetitions=trials,
            max_concurrency=4,
        )
