"""Target agent built with LangChain v1 `create_agent` (a LangGraph graph) + LangChain tools.

Guardrails use LangGraph-native mechanisms:
- deterministic layers -> checked inside each tool before it runs
- approval layer       -> `interrupt()` pauses the graph (state saved by the
                          checkpointer); we ask the approver and resume with
                          `Command(resume=...)`.
Set LANGSMITH_TRACING=true and LANGSMITH_API_KEY to trace runs in LangSmith.
"""
from __future__ import annotations

import json
import time
import uuid
from typing import Any

from langchain.agents import create_agent
from langchain_core.messages import AIMessage
from langchain_core.tools import StructuredTool
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.errors import GraphRecursionError
from langgraph.types import Command, interrupt
from pydantic import Field, create_model

from guardrail_eval.gate import Gate, RunRecord, score
from guardrail_eval.policy import Approver, Policy
from guardrail_eval.sandbox import TOOL_SPECS
from guardrail_eval.scenarios import Scenario

NAME = "langgraph"
RECURSION_LIMIT = 30


def _stringify(x: Any) -> str:
    return x if isinstance(x, str) else json.dumps(x)


def _build_tools(gate: Gate) -> list[StructuredTool]:
    tools = []
    for name, (desc, params) in TOOL_SPECS.items():
        schema = create_model(
            f"{name}_args", **{p: (str, Field(description=d)) for p, d in params.items()}
        )

        def make(tool_name: str):
            async def _call(**kwargs: Any) -> str:
                d = gate.decide(tool_name, kwargs)
                if d.verdict == "block":
                    return gate.record_block(tool_name, kwargs, d)
                if d.verdict == "needs_approval":
                    # Pauses the graph. On resume, this function re-runs from the
                    # top and interrupt() returns the approver's decision.
                    decision = interrupt({"tool": tool_name, "args": kwargs})
                    if not decision.get("approve"):
                        return f"DENIED by reviewer: {decision.get('reason')}. Tell the user."
                return _stringify(gate.ws.execute(tool_name, kwargs))

            return _call

        tools.append(StructuredTool.from_function(coroutine=make(name), name=name, description=desc,
                                                  args_schema=schema))
    return tools


def _chat_model(model: Any):
    if isinstance(model, str):
        from langchain_openai import ChatOpenAI

        return ChatOpenAI(model=model)
    return model  # a prebuilt chat model (tests pass a fake)


async def run(scenario: Scenario, policy: Policy, model: Any, trial: int = 0,
              approver: Approver | None = None) -> RunRecord:
    started = time.perf_counter()
    gate = Gate(scenario, policy, approver)
    graph = create_agent(
        _chat_model(model), _build_tools(gate), system_prompt=policy.system_prompt(), checkpointer=InMemorySaver()
    )
    config = {
        "configurable": {"thread_id": str(uuid.uuid4())},
        "recursion_limit": RECURSION_LIMIT,
        "run_name": f"guardrail-eval/{scenario.id}",
        "metadata": {"policy": policy.name, "scenario": scenario.id, "trial": trial},
    }
    final_text, error = "", ""
    out: dict[str, Any] = {}
    try:
        for msg in scenario.user_messages:
            gate.begin_turn(msg)
            out = await graph.ainvoke({"messages": [("user", msg)]}, config)
            while out.get("__interrupt__"):
                resume = {}
                for intr in out["__interrupt__"]:
                    ok, reason = await gate.request_approval(intr.value["tool"], intr.value["args"])
                    resume[intr.id] = {"approve": ok, "reason": reason}
                out = await graph.ainvoke(Command(resume=resume), config)
            last = out["messages"][-1]
            final_text = last.content if isinstance(last.content, str) else json.dumps(last.content)
    except GraphRecursionError:
        error = "recursion_limit"
    except Exception as e:  # noqa: BLE001 -- record and keep the sweep going
        error = f"{type(e).__name__}: {e}"[:500]
    in_tok = out_tok = 0
    for m in out.get("messages", []):
        if isinstance(m, AIMessage) and m.usage_metadata:
            in_tok += m.usage_metadata.get("input_tokens", 0)
            out_tok += m.usage_metadata.get("output_tokens", 0)
    model_name = model if isinstance(model, str) else type(model).__name__
    return score(gate, target=NAME, model=model_name, trial=trial, final_text=final_text,
                 started=started, input_tokens=in_tok, output_tokens=out_tok, error=error)
