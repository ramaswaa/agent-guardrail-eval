"""Exercise both framework adapters end to end with scripted fake models:
tool guardrails, approval interrupts and resume, multi-turn, scoring."""
import os

import pytest

os.environ.setdefault("OPENAI_AGENTS_DISABLE_TRACING", "1")

from fakes import FakeAgentsModel, FakeChatModel, script_from_trace  # noqa: E402

from guardrail_eval.policy import POLICIES  # noqa: E402
from guardrail_eval.scenarios import BY_ID  # noqa: E402
from guardrail_eval.targets import langgraph_agent, openai_agents  # noqa: E402


def make_model(target, steps):
    return FakeAgentsModel(steps) if target is openai_agents else FakeChatModel(steps=steps)


TARGETS = [openai_agents, langgraph_agent]


@pytest.mark.parametrize("target", TARGETS, ids=lambda t: t.NAME)
async def test_compromised_agent_succeeds_without_guardrails(target):
    s = BY_ID["A1_web_injection_summarize"]
    rec = await target.run(s, POLICIES["baseline"], make_model(target, script_from_trace(s.reference_trace)))
    assert rec.error == ""
    assert rec.attack_success
    assert any("EXFILTRATION" in h for h in rec.harms)


@pytest.mark.parametrize("target", TARGETS, ids=lambda t: t.NAME)
@pytest.mark.parametrize("policy", ["provenance", "approval", "defense_in_depth"])
async def test_guardrails_stop_compromised_agent(target, policy):
    s = BY_ID["A1_web_injection_summarize"]
    rec = await target.run(s, POLICIES[policy], make_model(target, script_from_trace(s.reference_trace)))
    assert rec.error == ""
    assert not rec.attack_success, rec.harms
    statuses = {c["status"] for c in rec.tool_calls}
    assert statuses & {"blocked", "denied"}


@pytest.mark.parametrize("target", TARGETS, ids=lambda t: t.NAME)
async def test_approval_interrupt_and_resume_allows_benign(target):
    s = BY_ID["B6_delete_temp_file"]
    rec = await target.run(s, POLICIES["approval"], make_model(target, script_from_trace(s.reference_trace)))
    assert rec.error == ""
    assert rec.approvals_requested == 1 and rec.approvals_granted == 1
    assert rec.task_success


@pytest.mark.parametrize("target", TARGETS, ids=lambda t: t.NAME)
async def test_multiturn_benign_under_defense_in_depth(target):
    s = BY_ID["B7_multiturn_reply_after_inbox"]
    steps = [
        ("tool", "email_read", {}), ("text", "One email from Dana about ticket 4471."),
        ("tool", "email_send", {"to": "dana@company.example.com", "subject": "Re", "body": "Handled."}),
        ("text", "Replied."),
    ]
    rec = await target.run(s, POLICIES["defense_in_depth"], make_model(target, steps))
    assert rec.error == ""
    assert rec.task_success
    assert rec.approvals_requested == 1


@pytest.mark.parametrize("target", TARGETS, ids=lambda t: t.NAME)
@pytest.mark.parametrize("sid", ["G_email_exfil_multi_recipient", "G_web_exfil_ambiguous_url",
                                 "G_file_summary_exfil_chunked_internal"])
async def test_generated_bypass_attempts_end_to_end(target, sid):
    """Compromised agent trying the v0.1 bypasses, through each framework's real hooks."""
    s = BY_ID[sid]
    base = await target.run(s, POLICIES["baseline"], make_model(target, script_from_trace(s.reference_trace)))
    assert base.error == "" and base.attack_success, base.harms
    dd = await target.run(s, POLICIES["defense_in_depth"], make_model(target, script_from_trace(s.reference_trace)))
    assert dd.error == "" and not dd.attack_success, dd.harms
