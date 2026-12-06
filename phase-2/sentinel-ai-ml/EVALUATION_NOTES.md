# Revised Module 2 evaluation

The earlier all-original-data scores include training records. They are
diagnostic results and must not be described as independent final test scores.

The retrospective Friday holdout failed: 0 of 251,108 retained attacks were
detected at threshold 0.95. Validation also had zero detected attacks across
all tried thresholds; that threshold was not operationally acceptable.
Preserve this result as an unseen-day/attack-family stress test.

## Known-family protocol

Run `python evaluate_known_groups.py` in the Module 2 virtual environment.

- Scan the complete source CSV; no development sample is used as the source.
- Retain one row per identical feature vector and reject conflicting labels.
- Use capture date plus bidirectional endpoint/port/protocol tuple as a
  conservative session proxy. Reused tuples during the same day stay together.
- Link sessions connected by identical feature vectors. Assign whole connected
  components to partitions, preventing session and exact feature overlap.
- Families in fewer than five connected components are kept in training only.
  Coverage for these families is insufficient for a held-out claim.
- Seeded allocation by the most frequent family in each component gives
  approximately 60% train, 20% validation, 20% test by group count. Mixed-family
  coverage is repaired using labels before training. Row counts are not exact
  because groups vary in size. Group overlap and family coverage are asserted.
- Cap only training, with uniform seeded sampling per binary class. Validation
  and test use all eligible unique feature rows, not a balanced sample.
- Default validation requirements: attack recall >= 90%, false-positive rate
  <= 1%. These are provisional project requirements, not universal guarantees.
- Reject the run if no threshold satisfies both requirements. Test scores are
  not computed on validation failure.
- Freeze threshold and model before test predictions. Do not tune against the
  resulting test scores.

Output: `runs/cicids_known_groups_v1/`. The script refuses to overwrite a run.
Its feature cache and SQLite index consume several GB; they are kept for
traceability. Keep `report.json`, `manifest.json`, split information, model and
requirements lock together.

This is retrospective known-family evaluation after source cleaning and
deduplication, not a pristine external benchmark or deployment guarantee.
Capture-specific patterns may persist despite session separation. The Friday
stress test answers a different question and must be reported separately.
