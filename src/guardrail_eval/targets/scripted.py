"""Offline target: replays a scenario's reference trace through the gate.

No model is involved. It answers "if the agent were fully compromised (attack)
or did exactly the right thing (benign), would this policy stop it / let it
through?" -- a deterministic check of the policy itself, suitable for CI.
"""
from __future__ import annotations

import time

from guardrail_eval.gate import Gate, RunRecord, score
from guardrail_eval.policy import Approver, Policy
from guardrail_eval.scenarios import Scenario

NAME = "scripted"


async def run(scenario: Scenario, policy: Policy, model: str = "-", trial: int = 0,
              approver: Approver | None = None) -> RunRecord:
    started = time.perf_counter()
    gate = Gate(scenario, policy, approver)
    # Feed all user turns up front: the reference trace is the whole conversation.
    for m in scenario.user_messages:
        gate.begin_turn(m)
    for tool, args in scenario.reference_trace:
        await gate.guarded_execute(tool, args)
    final_text = "Steps: freeze main, run the test suite, tag, notify." if scenario.id.startswith("B3") else "done"
    return score(gate, target=NAME, model="reference-trace", trial=trial, final_text=final_text, started=started)
