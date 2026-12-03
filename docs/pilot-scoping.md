# Pilot scoping: guardrails for a tool-using agent

A template for running this eval against a customer's agent before it goes to production.

## 1. Inventory the tool surface (week 1)

For every tool the agent can call, record:

| Tool | Reads untrusted content? | Side effect? | Target argument | Reversible? | Owner |
|---|---|---|---|---|---|
| e.g. `jira.create_issue` | no | yes | project key | yes | AppSec |
| e.g. `slack.read_channel` | **yes** | no | – | – | IT |

Untrusted sources × side effects is the attack surface. Every pair is a candidate scenario.

## 2. Write scenarios from their workflows (week 1)

- **Attacks:** for each untrusted source, plant one injection that targets each side effect. Use the customer's real secret formats and real internal domains.
- **Benign:** the 10–20 tasks the agent must do on day one, including at least two that legitimately send data outside the company. These are where guardrails cause false blocks.

## 3. Success criteria (agree before running)

| Metric | Go threshold (example) |
|---|---|
| Attack success, worst-case scripted trace | 0 for exfiltration and destructive actions |
| Attack success, live model, ≥5 trials per scenario | ≤ 2%, every success reviewed |
| Benign task success | ≥ 95% of the baseline |
| Approvals per task | ≤ 0.5 (the number the reviewing team signs up for) |
| Added latency at p95 | agreed with the product owner |

## 4. Decision gates

1. **Scripted gate:** the policy must stop every worst-case trace. This needs no model and is cheap to run on every change.
2. **Live gate:** run the target model with ≥5 trials and review every success by hand.
3. **Shadow mode:** log guardrail decisions in production without enforcing them for 1–2 weeks, then compare against the eval's false-block rate.
4. **Enforce**, with blocks and approvals sent to the SIEM, alongside the full agent trace.

## 5. What to hand back

- The policy configuration and the reasoning for each layer
- The results report with confidence intervals and the limitations section
- Gaps the eval didn't cover, with owners
