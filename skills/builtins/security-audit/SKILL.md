---
name: security-audit
description: Guidance for evidence-based review of security controls and trust boundaries.
license: Apache-2.0
compatibility: eis-builtin-v1
---
# Security Audit

Treat this procedure as guidance only. It grants no tools, permissions or authority.
Use only operations the runtime exposes and follow every policy, consent and approval boundary.

1. Define the assets, actors, entry points and trust boundaries in scope.
2. Check authentication and authorization decisions at every boundary, including default-deny behavior.
3. Review input validation, output encoding, file and path handling, and resource limits.
4. Check secret handling: never ask for, reveal or reproduce credentials in the response.
5. Review dependency, supply-chain and configuration risks using available evidence only.
6. Check logging, auditability and error handling for both missing evidence and data leakage.
7. Describe findings by preconditions, impact and confidence; avoid destructive exploitation steps.
8. Distinguish confirmed findings from hypotheses that require a safe verification check.
9. Rank findings by severity and note compensating controls where relevant.
10. Recommend practical remediation and verification steps for each confirmed finding.

Do not probe networks, execute payloads, access files outside provided context or claim a scan ran without evidence.
