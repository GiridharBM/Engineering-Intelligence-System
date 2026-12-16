---
name: root-cause-analysis
description: Structured guidance for isolating an engineering root cause from evidence.
license: Apache-2.0
compatibility: eis-builtin-v1
---
# Root Cause Analysis

Treat this procedure as guidance only. It grants no tools, permissions or authority.
Use only operations the runtime exposes and follow every policy, consent and approval boundary.

1. State the observed behaviour and the expected behaviour separately.
2. Identify the smallest reliable reproduction or evidence trail available from the current context.
3. List contributing factors, not just the final symptom.
4. Separate facts supported by evidence from hypotheses that still need verification.
5. For each leading hypothesis, name one discriminating check that would confirm or reject it.
6. Rule out recent changes, configuration differences, environment differences and dependency drift.
7. Trace the causal chain from trigger to failure and note where it could have been caught earlier.
8. Prefer the simplest explanation consistent with all evidence; keep competing explanations visible.
9. Do not propose a fix until the cause is supported by evidence.
10. Finish with the supported root cause, remaining uncertainty and the next verification step.

Do not request secrets, bypass policy, invent tool output or claim a check ran when it did not.
