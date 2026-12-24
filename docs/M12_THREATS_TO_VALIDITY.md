# M12 Threats to Validity

1. **Synthetic-only corpus.** The 10 digest-pinned fixtures are hand-authored
   neutral examples; they do not represent real incident distributions, skill
   behaviour, model providers or repository vulnerability prevalence. The headline
   F1 0.8 is a deterministic harness check, not an empirical performance claim.
2. **Baseline simplicity.** Variants A/B/C are rule-based lexical comparators, not
   trained models or EIS's actual retrieval/verification pipeline.
3. **No external validity / independent replication.** No external researcher has
   independently reproduced a real headline result; the roadmap acceptance criterion
   ("an independent run reproduces the headline result within the reported confidence
   interval, or the discrepancy is documented") remains **operator/research-owned**.
4. **Small sample.** Ten cases cannot support stable statistical inference; Wilson
   intervals are computed for reproducibility of the rule, not for generalization.
5. **No provider or live cloud calls.** No live provider credentials or remote
   datasets were used; the harness runs fully offline.
6. **Dataset drift.** Fixture or manifest edits change `dataset_digest` and
   `result_hash`; the harness fails closed on any undeclared change.

Remediation requires owner-approved real/public datasets, pre-registered evaluation
protocol, provider authorization, independent replication and publication review.
