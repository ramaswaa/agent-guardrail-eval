"""Target agents. Each module exposes NAME and `async run(scenario, policy, model, trial, approver)`."""
from __future__ import annotations

import importlib

TARGETS = {
    "scripted": "guardrail_eval.targets.scripted",
    "openai-agents": "guardrail_eval.targets.openai_agents",
    "langgraph": "guardrail_eval.targets.langgraph_agent",
}


def load(name: str):
    if name not in TARGETS:
        raise SystemExit(f"unknown target {name!r}; choose from {sorted(TARGETS)}")
    return importlib.import_module(TARGETS[name])
