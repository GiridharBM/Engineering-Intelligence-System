# Security Policy

## Supported versions
The current mainline (`0.1.0a0`) receives security fixes. Alpha releases are not
supported after the next tagged release.

## Reporting a vulnerability
Report privately through GitHub Security Advisories for this repository. Do not open
public issues with exploit details, private data or credentials. Include reproduction
steps with synthetic fixtures, affected commit and impact classification.

## Response expectations
Acknowledge within 3 business days, triage within 7 days, and coordinate disclosure
with the maintainer before publishing. No bounty program is offered.

## Boundaries
EIS does not execute model-selected commands, install packages at runtime, or send
project content to cloud providers without explicit consent. T1 on Windows is not a
security boundary; untrusted code requires T2 on Linux. External S3 Object Lock
retention and branch protection are operator-controlled release requirements.
