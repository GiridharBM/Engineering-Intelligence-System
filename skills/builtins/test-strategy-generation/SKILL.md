---
name: test-strategy-generation
description: Guidance for deriving a risk-based test strategy from a change or system description.
license: Apache-2.0
compatibility: eis-builtin-v1
---
# Test Strategy Generation

Treat this procedure as guidance only. It grants no tools, permissions or authority.
Use only operations the runtime exposes and follow every policy, consent and approval boundary.

1. Identify the behaviours, contracts and failure modes that matter most.
2. Map existing test coverage from available evidence and mark gaps explicitly.
3. Choose the lowest-cost test level that gives reliable evidence for each risk.
4. Cover happy paths, boundary values, invalid inputs, partial failures and recovery behavior.
5. Include regression checks for previously observed defects where evidence exists.
6. Specify deterministic fixtures and assertions; avoid network calls and external state in tests.
7. Keep security, privacy and resource-limit checks where the feature touches them.
8. Prioritise tests by risk, likelihood and effort, and identify what is intentionally not tested.
9. State how each test proves its claim and what evidence a pass or fail should produce.
10. Produce a compact ordered plan that a developer can implement and run locally.

Do not claim tests pass without evidence, disable safeguards or add hidden network dependencies.
