# Refusal Cluster Suppression Reducer

A self-contained Python tool that groups refused and cancelled network tasks into root-cause clusters, scores reissue risk, and recommends whether each cluster should be suppressed, rewritten, merged, or safely reissued.

## What it does

Given a set of refused/cancelled task records, the reducer:

1. **Clusters** records by task theme, refusal reason, temporal proximity, and target-surface similarity
2. **Scores** each cluster for duplicate-wave risk, scope ambiguity, contributor mismatch risk, and safe-to-reissue likelihood
3. **Emits** a deterministic JSON artifact with actionable recommendations

The output is designed for reviewers who need to cut duplicate issuance, reduce no-response churn, and tighten task-generation quality.

## Usage

```bash
python3 refusal_cluster_reducer.py
```

No external dependencies — only Python stdlib (`json`, `hashlib`, `collections`, `datetime`, `typing`).

## Programmatic use

```python
from refusal_cluster_reducer import reduce_refusals, RECORDS

# With live UTC timestamp (production):
result = reduce_refusals(my_records)

# With a fixed timestamp (deterministic testing / audit replay):
from datetime import datetime
result = reduce_refusals(my_records, eval_ts=datetime.fromisoformat("2026-04-24T00:00:00+02:00"))
```

## Output fields

| Field | Description |
|---|---|
| `total_refusal_records` | Number of input records |
| `cluster_count` | Number of root-cause clusters |
| `root_cause_counts` | Records grouped by refusal reason |
| `duplicate_wave_count` | Clusters flagged as duplicate waves |
| `reissue_block_count` | Clusters blocked from reissue (suppress/merge) |
| `action_counts` | Count of each recommended action |
| `prioritized_suppression_queue` | Ordered list of clusters by severity with recommended actions |

## Recommended actions

| Action | When |
|---|---|
| `suppress` | Duplicate burst or recent no-response still in cooldown |
| `rewrite` | Wrong scope or verification failure |
| `merge` | Already-done overlap |
| `reissue` | Stale no-response with adequate cooldown and diverse targets |

## Failure modes covered

- `duplicate` — duplicate-wave bursts on the same target
- `wrong_scope` — scope mismatch between task and target surface
- `no_response` — no response from target (cooldown-based triage)
- `already_done` — overlap with previously completed tasks
- `verification_failure` — context or verification check failure

## License

MIT
