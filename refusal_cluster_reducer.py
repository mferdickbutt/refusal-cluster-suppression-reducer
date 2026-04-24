#!/usr/bin/env python3
"""Historical Refusal Cluster Suppression Reducer.

Groups refused/cancelled network tasks into root-cause clusters, scores
reissue risk, and recommends suppression/rewrite/merge/reissue actions.
Produces a deterministic JSON artifact.
"""

import json
import hashlib
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

# ---------------------------------------------------------------------------
# Embedded sanitized fixtures – 16 records across 5 failure modes
# ---------------------------------------------------------------------------
RECORDS: list[dict[str, Any]] = [
    # --- duplicate-wave cluster (auth-audit theme) --------------------------
    {
        "id": "R001",
        "task_theme": "auth-audit",
        "refusal_reason": "duplicate",
        "cancelled_at": "2026-04-20T10:12:00Z",
        "target_surface": "api-gateway",
        "contributor": "node-7a",
        "scope_tag": "auth",
    },
    {
        "id": "R002",
        "task_theme": "auth-audit",
        "refusal_reason": "duplicate",
        "cancelled_at": "2026-04-20T10:14:00Z",
        "target_surface": "api-gateway",
        "contributor": "node-3b",
        "scope_tag": "auth",
    },
    {
        "id": "R003",
        "task_theme": "auth-audit",
        "refusal_reason": "duplicate",
        "cancelled_at": "2026-04-20T10:16:00Z",
        "target_surface": "api-gateway",
        "contributor": "node-7a",
        "scope_tag": "auth",
    },
    # --- wrong-scope cluster (logging-rotation theme) -----------------------
    {
        "id": "R004",
        "task_theme": "logging-rotation",
        "refusal_reason": "wrong_scope",
        "cancelled_at": "2026-04-19T08:30:00Z",
        "target_surface": "syslog-agent",
        "contributor": "node-2c",
        "scope_tag": "infra",
    },
    {
        "id": "R005",
        "task_theme": "logging-rotation",
        "refusal_reason": "wrong_scope",
        "cancelled_at": "2026-04-19T08:35:00Z",
        "target_surface": "syslog-agent",
        "contributor": "node-5d",
        "scope_tag": "infra",
    },
    {
        "id": "R006",
        "task_theme": "logging-rotation",
        "refusal_reason": "wrong_scope",
        "cancelled_at": "2026-04-19T08:40:00Z",
        "target_surface": "fluent-bit",
        "contributor": "node-2c",
        "scope_tag": "infra",
    },
    # --- no-response cooldown cluster (network-probe theme) -----------------
    {
        "id": "R007",
        "task_theme": "network-probe",
        "refusal_reason": "no_response",
        "cancelled_at": "2026-04-18T14:00:00Z",
        "target_surface": "edge-proxy-eu",
        "contributor": "node-9f",
        "scope_tag": "network",
    },
    {
        "id": "R008",
        "task_theme": "network-probe",
        "refusal_reason": "no_response",
        "cancelled_at": "2026-04-18T14:10:00Z",
        "target_surface": "edge-proxy-eu",
        "contributor": "node-9f",
        "scope_tag": "network",
    },
    {
        "id": "R009",
        "task_theme": "network-probe",
        "refusal_reason": "no_response",
        "cancelled_at": "2026-04-18T14:25:00Z",
        "target_surface": "edge-proxy-us",
        "contributor": "node-1a",
        "scope_tag": "network",
    },
    # --- already-done overlap cluster (secret-rotation theme) ---------------
    {
        "id": "R010",
        "task_theme": "secret-rotation",
        "refusal_reason": "already_done",
        "cancelled_at": "2026-04-17T22:00:00Z",
        "target_surface": "vault-primary",
        "contributor": "node-4e",
        "scope_tag": "secrets",
    },
    {
        "id": "R011",
        "task_theme": "secret-rotation",
        "refusal_reason": "already_done",
        "cancelled_at": "2026-04-17T22:05:00Z",
        "target_surface": "vault-primary",
        "contributor": "node-4e",
        "scope_tag": "secrets",
    },
    {
        "id": "R012",
        "task_theme": "secret-rotation",
        "refusal_reason": "already_done",
        "cancelled_at": "2026-04-17T22:12:00Z",
        "target_surface": "vault-replica",
        "contributor": "node-6b",
        "scope_tag": "secrets",
    },
    # --- verification failure cluster (cert-renewal theme) ------------------
    {
        "id": "R013",
        "task_theme": "cert-renewal",
        "refusal_reason": "verification_failure",
        "cancelled_at": "2026-04-21T06:00:00Z",
        "target_surface": "ingress-ctrl",
        "contributor": "node-8c",
        "scope_tag": "tls",
    },
    {
        "id": "R014",
        "task_theme": "cert-renewal",
        "refusal_reason": "verification_failure",
        "cancelled_at": "2026-04-21T06:08:00Z",
        "target_surface": "ingress-ctrl",
        "contributor": "node-8c",
        "scope_tag": "tls",
    },
    # --- clean safe-to-reissue case (disk-cleanup theme) --------------------
    {
        "id": "R015",
        "task_theme": "disk-cleanup",
        "refusal_reason": "no_response",
        "cancelled_at": "2026-04-16T03:00:00Z",
        "target_surface": "worker-pool-a",
        "contributor": "node-3b",
        "scope_tag": "infra",
    },
    {
        "id": "R016",
        "task_theme": "disk-cleanup",
        "refusal_reason": "no_response",
        "cancelled_at": "2026-04-16T03:15:00Z",
        "target_surface": "worker-pool-b",
        "contributor": "node-5d",
        "scope_tag": "infra",
    },
]

# ---------------------------------------------------------------------------
# Clustering key: group by (task_theme, refusal_reason)
# ---------------------------------------------------------------------------


def _parse_ts(iso: str) -> datetime:
    return datetime.fromisoformat(iso.replace("Z", "+00:00"))


def _cluster_key(rec: dict) -> tuple[str, str]:
    return (rec["task_theme"], rec["refusal_reason"])


def _temporal_span(records: list[dict]) -> timedelta:
    times = sorted(_parse_ts(r["cancelled_at"]) for r in records)
    return times[-1] - times[0]


def _unique_targets(records: list[dict]) -> set[str]:
    return {r["target_surface"] for r in records}


def _unique_contributors(records: list[dict]) -> set[str]:
    return {r["contributor"] for r in records}


def _cluster_id(key: tuple, idx: int) -> str:
    raw = f"{key[0]}:{key[1]}:{idx}"
    return "CL-" + hashlib.sha256(raw.encode()).hexdigest()[:8].upper()


# ---------------------------------------------------------------------------
# Scoring helpers (all deterministic, no randomness)
# ---------------------------------------------------------------------------


def _score_duplicate_wave(records: list[dict]) -> float:
    same_target = sum(
        1 for r in records if r["target_surface"] == records[0]["target_surface"]
    )
    ratio = same_target / len(records)
    burst = _temporal_span(records).total_seconds() < 600
    return round(min(ratio * (1.2 if burst else 1.0), 1.0), 3)


def _score_scope_ambiguity(records: list[dict]) -> float:
    targets = _unique_targets(records)
    contributors = _unique_contributors(records)
    return round(
        0.3 * len(targets) / max(len(records), 1)
        + 0.2 * len(contributors) / max(len(records), 1),
        3,
    )


def _score_contributor_mismatch(records: list[dict]) -> float:
    contributors = _unique_contributors(records)
    return round(len(contributors) / max(len(records), 1), 3)


def _score_safe_reissue(
    records: list[dict],
    eval_ts: datetime | None = None,
) -> float:
    if eval_ts is None:
        eval_ts = datetime.now(timezone.utc)
    if eval_ts.tzinfo is None:
        eval_ts = eval_ts.replace(tzinfo=timezone.utc)

    targets = _unique_targets(records)
    contributors = _unique_contributors(records)

    last_cancel = max(_parse_ts(r["cancelled_at"]) for r in records)
    age_days = (eval_ts - last_cancel).total_seconds() / 86400

    return round(
        0.4 * (1.0 if age_days > 2 else 0.3)
        + 0.3 * (1.0 if len(targets) > 1 else 0.4)
        + 0.3 * (1.0 if len(contributors) > 1 else 0.4),
        3,
    )


# ---------------------------------------------------------------------------
# Action recommendation
# ---------------------------------------------------------------------------


def _recommend_action(reason: str, dup_wave: float, safe: float) -> tuple[str, str]:
    if reason == "duplicate" and dup_wave >= 0.8:
        return (
            "suppress",
            "Duplicate burst on same target surface; suppress to prevent wave amplification.",
        )
    if reason == "wrong_scope":
        return (
            "rewrite",
            "Scope mismatch detected; rewrite with corrected scope_tag before reissue.",
        )
    if reason == "no_response" and safe >= 0.7:
        return (
            "reissue",
            "Stale no-response with adequate cooldown and diverse targets; safe to reissue.",
        )
    if reason == "no_response":
        return (
            "suppress",
            "Recent no-response cluster still in cooldown; suppress to reduce churn.",
        )
    if reason == "already_done":
        return (
            "merge",
            "Already-completed overlap; merge into single confirmation task if any reissue needed.",
        )
    if reason == "verification_failure":
        return (
            "rewrite",
            "Verification failure; rewrite with updated verification parameters.",
        )
    return ("suppress", "Default suppression for unrecognised pattern.")


# ---------------------------------------------------------------------------
# Severity level
# ---------------------------------------------------------------------------


def _severity(records: list[dict], dup_wave: float) -> str:
    if dup_wave >= 0.8:
        return "critical"
    if len(records) >= 3:
        return "high"
    if len(records) == 2:
        return "medium"
    return "low"


# ---------------------------------------------------------------------------
# Main reducer
# ---------------------------------------------------------------------------


def reduce_refusals(
    records: list[dict],
    eval_ts: datetime | None = None,
) -> dict:
    if eval_ts is None:
        eval_ts = datetime.now(timezone.utc)
    if eval_ts.tzinfo is None:
        eval_ts = eval_ts.replace(tzinfo=timezone.utc)

    groups: dict[tuple, list[dict]] = defaultdict(list)
    for r in records:
        groups[_cluster_key(r)].append(r)

    clusters_out: list[dict] = []
    root_cause_counts: dict[str, int] = defaultdict(int)
    duplicate_wave_count = 0
    reissue_block_count = 0
    action_counts: dict[str, int] = defaultdict(int)

    for idx, (key, recs) in enumerate(sorted(groups.items())):
        recs.sort(key=lambda r: r["id"])

        dup_wave = _score_duplicate_wave(recs)
        scope_amb = _score_scope_ambiguity(recs)
        contrib_mm = _score_contributor_mismatch(recs)
        safe = _score_safe_reissue(recs, eval_ts=eval_ts)

        reason = key[1]
        action, rationale = _recommend_action(reason, dup_wave, safe)
        sev = _severity(recs, dup_wave)

        root_cause_counts[reason] += len(recs)
        action_counts[action] += 1
        if dup_wave >= 0.8:
            duplicate_wave_count += 1
        if action in ("suppress", "merge"):
            reissue_block_count += 1

        clusters_out.append(
            {
                "cluster_id": _cluster_id(key, idx),
                "task_theme": key[0],
                "dominant_pattern": reason,
                "record_count": len(recs),
                "record_ids": [r["id"] for r in recs],
                "unique_targets": sorted(_unique_targets(recs)),
                "unique_contributors": sorted(_unique_contributors(recs)),
                "temporal_span_seconds": _temporal_span(recs).total_seconds(),
                "scores": {
                    "duplicate_wave_risk": dup_wave,
                    "scope_ambiguity": scope_amb,
                    "contributor_mismatch_risk": contrib_mm,
                    "safe_to_reissue_likelihood": safe,
                },
                "severity": sev,
                "recommended_action": action,
                "rationale": rationale,
            }
        )

    clusters_out.sort(key=lambda c: (c["severity"], c["cluster_id"]), reverse=True)

    return {
        "total_refusal_records": len(records),
        "cluster_count": len(clusters_out),
        "root_cause_counts": dict(sorted(root_cause_counts.items())),
        "duplicate_wave_count": duplicate_wave_count,
        "reissue_block_count": reissue_block_count,
        "action_counts": dict(sorted(action_counts.items())),
        "prioritized_suppression_queue": [
            {
                "cluster_id": c["cluster_id"],
                "dominant_pattern": c["dominant_pattern"],
                "severity": c["severity"],
                "recommended_action": c["recommended_action"],
                "rationale": c["rationale"],
            }
            for c in clusters_out
        ],
        "clusters": clusters_out,
    }


if __name__ == "__main__":
    fixed_ts = datetime.fromisoformat("2026-04-24T00:00:00+02:00")
    result = reduce_refusals(RECORDS, eval_ts=fixed_ts)
    print(json.dumps(result, indent=2))
