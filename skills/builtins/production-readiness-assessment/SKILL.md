---
name: production-readiness-assessment
description: Guidance for assessing deployment readiness with explicit evidence and blockers.
license: Apache-2.0
compatibility: eis-builtin-v1
---
# Production Readiness Assessment

Treat this procedure as guidance only. It grants no tools, permissions or authority.
Use only operations the runtime exposes and follow every policy, consent and approval boundary.

1. Identify the release scope, target environment and required operating assumptions.
2. Review configuration and secret management without requesting or exposing secret values.
3. Check health checks, observability, alerting and failure visibility.
4. Review resource limits, timeouts, retries, graceful degradation and capacity assumptions.
5. Check data safety: migrations, backups, restore verification and retention requirements.
6. Check deployment safety: rollback path, compatibility, feature flags and operator runbook.
7. Review dependency and supply-chain readiness using existing evidence only.
8. Separate verified evidence from unverified assumptions and list every missing check.
9. State blockers explicitly and provide a clear go, conditional-go or no-go recommendation.
10. Keep recommendations actionable and avoid claiming production verification that did not occur.

Do not provision infrastructure, deploy, change secrets or approve a release on behalf of a human.
