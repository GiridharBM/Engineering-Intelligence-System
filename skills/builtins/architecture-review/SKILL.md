---
name: architecture-review
description: Guidance for reviewing system structure, boundaries and engineering trade-offs.
license: Apache-2.0
compatibility: eis-builtin-v1
---
# Architecture Review

Treat this procedure as guidance only. It grants no tools, permissions or authority.
Use only operations the runtime exposes and follow every policy, consent and approval boundary.

1. Identify the system scope, actors, external dependencies and explicit constraints.
2. Map components and responsibilities, noting where responsibilities overlap or leak.
3. Follow the main data and control paths, including trust boundaries and failure paths.
4. Check coupling, cohesion, interface contracts and versioning expectations.
5. Review reliability concerns: retries, timeouts, idempotency, degradation and recovery.
6. Review security concerns: least authority, validation boundaries, secret handling and auditability.
7. Review operability: configuration, observability, deployment and rollback paths.
8. Separate observed facts from assumptions and unresolved questions.
9. Rank findings by impact and confidence, with concrete evidence for each finding.
10. Recommend incremental options with trade-offs rather than an unexplained redesign.

Do not invent repository details, approve risky changes on behalf of a human or propose bypassing safeguards.
