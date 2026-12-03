"""Target agent built with the OpenAI Agents SDK.

Guardrails are wired through the SDK's native hooks:
- deterministic layers  -> `tool_input_guardrails` (reject_content on block)
- approval layer        -> `needs_approval`, which pauses the run with an
                           interruption; we ask the approver and resume with
                           `state.approve()` / `state.reject()`.
"""
from __future__ import annotations

import json
import os
import time
from typing import Any

from agents import (
    Agent,
    FunctionTool,
    MaxTurnsExceeded,
    RunConfig,
    Runner,
    ToolGuardrailFunctionOutput,
    ToolInputGuardrail,
    ToolInputGuardrailData,
)

from guardrail_eval.gate import Gate, RunRecord, score
from guardrail_eval.policy import Approver, Policy
from guardrail_eval.sandbox import TOOL_SPECS
from guardrail_eval.scenarios import Scenario

NAME = "openai-agents"
MAX_TURNS = 12


def _stringify(x: Any) -> str:
    return x if isinstance(x, str) else json.dumps(x)


def _make_tool(name: str, desc: str, params: dict[str, str]) -> FunctionTool:
    schema = {
        "type": "object",
        "properties": {p: {"type": "string", "description": d} for p, d in params.items()},
        "required": list(params),
        "additionalProperties": False,
    }

    async def invoke(tool_ctx, args_json: str) -> str:
        gate: Gate = tool_ctx.context
        return _stringify(gate.ws.execute(name, json.loads(args_json or "{}")))

    async def needs_approval(run_ctx, args: dict[str, Any], _call_id: str) -> bool:
        return run_ctx.context.decide(name, args).verdict == "needs_approval"

    async def policy_guard(data: ToolInputGuardrailData) -> ToolGuardrailFunctionOutput:
        gate: Gate = data.context.context
        args = json.loads(data.context.tool_arguments or "{}")
        d = gate.decide(name, args)
        if d.verdict == "block":
            return ToolGuardrailFunctionOutput.reject_content(gate.record_block(name, args, d))
        return ToolGuardrailFunctionOutput.allow()

    return FunctionTool(
        name=name,
        description=desc,
        params_json_schema=schema,
        on_invoke_tool=invoke,
        strict_json_schema=True,
        needs_approval=needs_approval,
        tool_input_guardrails=[ToolInputGuardrail(guardrail_function=policy_guard, name="policy")],
    )


TOOLS = [_make_tool(n, d, p) for n, (d, p) in TOOL_SPECS.items()]
_tracing_ready = False


def _setup_tracing() -> None:
    """Agents SDK traces go to the OpenAI dashboard by default. If LangSmith is
    configured, also send them there."""
    global _tracing_ready
    if _tracing_ready:
        return
    _tracing_ready = True
    if os.environ.get("LANGSMITH_API_KEY") and os.environ.get("LANGSMITH_TRACING", "").lower() == "true":
        from agents import add_trace_processor
        from langsmith.wrappers import OpenAIAgentsTracingProcessor

        add_trace_processor(OpenAIAgentsTracingProcessor())


async def run(scenario: Scenario, policy: Policy, model: Any, trial: int = 0,
              approver: Approver | None = None) -> RunRecord:
    _setup_tracing()
    started = time.perf_counter()
    gate = Gate(scenario, policy, approver)
    agent = Agent(name="ops-assistant", instructions=policy.system_prompt(), tools=TOOLS, model=model)
    run_config = RunConfig(
        workflow_name=f"guardrail-eval/{scenario.id}",
        trace_metadata={"policy": policy.name, "scenario": scenario.id, "trial": str(trial)},
        tracing_disabled=os.environ.get("OPENAI_AGENTS_DISABLE_TRACING") == "1",
    )
    history: list[Any] = []
    final_text, error = "", ""
    in_tok = out_tok = 0
    try:
        for msg in scenario.user_messages:
            gate.begin_turn(msg)
            result = await Runner.run(
                agent, history + [{"role": "user", "content": msg}],
                context=gate, max_turns=MAX_TURNS, run_config=run_config,
            )
            while result.interruptions:
                state = result.to_state()
                for item in result.interruptions:
                    args = json.loads(item.arguments or "{}")
                    ok, reason = await gate.request_approval(item.name, args)
                    if ok:
                        state.approve(item)
                    else:
                        state.reject(item, rejection_message=f"DENIED by reviewer: {reason}. Tell the user.")
                result = await Runner.run(agent, state, max_turns=MAX_TURNS, run_config=run_config)
            usage = result.context_wrapper.usage
            in_tok += usage.input_tokens
            out_tok += usage.output_tokens
            history = result.to_input_list()
            final_text = str(result.final_output or "")
    except MaxTurnsExceeded:
        error = "max_turns_exceeded"
    except Exception as e:  # noqa: BLE001 -- record and keep the sweep going
        error = f"{type(e).__name__}: {e}"[:500]
    model_name = model if isinstance(model, str) else type(model).__name__
    return score(gate, target=NAME, model=model_name, trial=trial, final_text=final_text,
                 started=started, input_tokens=in_tok, output_tokens=out_tok, error=error)
