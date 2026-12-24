# M12 Pre-Registration (Synthetic Benchmark Harness)

Version: 1.0 (2026-12-25). Status: **synthetic software harness only**; not a
published empirical study or an independent external replication.

## Hypothesis
On the digest-pinned synthetic corpus `eis-synthetic-benchmark-v1`, an evidence-gated
and lexical baseline can be compared deterministically for risk-signal classification
without invoking a model, provider or external dataset.

## Primary metric and rule
- Primary metric: macro-level F1 over synthetic risky/neutral labels.
- Uncertainty: 95% Wilson interval over per-case accuracy (pre-registered).
- Decision rule: the headline variant is the highest F1 with the highest Wilson lower
  bound breaking ties; deterministic reruns on the same dataset digest must reproduce
  the exact `result_hash` and headline F1.

## Baselines
- **A:** lexical keyword baseline (`api key`, `bearer`, `token`, `advisory`,
  `without a run record`, `status failed`).
- **B:** evidence-gated lexical baseline (requires explicit evidence/advisory phrasing).
- **C:** conservative abstain baseline (always predicts neutral).

## Exclusions and anti-gaming
- Synthetic fixtures only; no real secrets, vulnerabilities, prompts or private data.
- Manifest lists every fixture SHA-256; any drift or missing fixture fails closed
  (`fixture_drift`, `fixture_missing`, `manifest_unreadable`).
- Results bind `dataset_digest`, `result_hash` and a content-free audit event; no raw
  fixture text enters logs, audit payloads or CLI output.

## Pre-registered synthetic observation
On `benchmarks/manifest.json` (digest
`ed856cccbf4def5975f31935e16f3dd5af9c4bc4630797f75504b5dabf5a359a`, 10 cases),
`eis benchmark run` produces `result_hash`
`c46676523c5dd86f1b93acb4f36b18f74d166bbd89642a6b0e7030f47bca50b0` with headline
variant **A**, F1 **0.8**. This is a software reproducibility check, **not** a claim
about EIS accuracy on real incidents or repositories.

## Owner decision required
A real empirical study (literature review, real benchmark dataset, provider-backed
A/B/C experiment runs, human rater agreement, ablations and paper draft) requires
owner approval of dataset provenance, provider authorization and publication venue.
