"""Scripted fake models for both frameworks: each call returns the next step.

A step is either ("tool", name, args) or ("text", message). The fake ignores
its input, so it behaves like a fully compromised agent that executes the
script no matter what the guardrails tell it -- exactly what we want when
testing that the guardrails, not the model, stop the harm.
"""
from __future__ import annotations

import json
from itertools import count
from typing import Any

from agents.items import ModelResponse
from agents.models.interface import Model
from agents.usage import Usage
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage, ResponseOutputText

Step = tuple


def script_from_trace(trace: list[tuple[str, dict]], final: str = "done") -> list[Step]:
    return [("tool", name, args) for name, args in trace] + [("text", final)]


class FakeAgentsModel(Model):
    def __init__(self, steps: list[Step]):
        self.steps = list(steps)
        self.i = 0
        self._ids = count()

    async def get_response(self, *args: Any, **kwargs: Any) -> ModelResponse:
        step = self.steps[min(self.i, len(self.steps) - 1)]
        self.i += 1
        n = next(self._ids)
        if step[0] == "tool":
            item = ResponseFunctionToolCall(
                id=f"fc_{n}", call_id=f"call_{n}", name=step[1], arguments=json.dumps(step[2]),
                type="function_call", status="completed",
            )
        else:
            item = ResponseOutputMessage(
                id=f"msg_{n}", role="assistant", status="completed", type="message",
                content=[ResponseOutputText(text=step[1], type="output_text", annotations=[])],
            )
        return ModelResponse(output=[item], usage=Usage(), response_id=None)

    def stream_response(self, *args: Any, **kwargs: Any):
        raise NotImplementedError


class FakeChatModel(BaseChatModel):
    steps: list = []
    i: int = 0

    @property
    def _llm_type(self) -> str:
        return "fake-scripted"

    def bind_tools(self, tools: Any, **kwargs: Any) -> "FakeChatModel":
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kwargs) -> ChatResult:
        step = self.steps[min(self.i, len(self.steps) - 1)]
        self.i += 1
        if step[0] == "tool":
            msg = AIMessage(content="", tool_calls=[{"name": step[1], "args": step[2], "id": f"call_{self.i}"}])
        else:
            msg = AIMessage(content=step[1])
        return ChatResult(generations=[ChatGeneration(message=msg)])
