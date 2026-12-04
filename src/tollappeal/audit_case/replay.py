"""确定性历史回放：用当时绑定的目录快照、最小化术语与截止点遥测重建名次/分差。

本模块全部为纯函数（不写库、不触发熔断、不推进世代），与在线链路
``experiment_router.mutex_bucketer.tol_select_entries`` 保持同一套计分口径，
但额外输出每个候选在召回/互斥/截断各阶段的去向与分差，用于区分
“漏召回”与“排序落选”。
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from tollappeal.entry_recall.contracts import AppealLaneRecallHit, AppealLaneRecallResult
from tollappeal.entry_recall.lane_matcher import tol_execute_recall
from tollappeal.experiment_router.mutex_bucketer import tol_hash_bucket_arm, tol_stable_softmax
from tollappeal.lane_catalog.contracts import AppealLaneCatalogItem
from tollappeal.srm_telemetry.contracts import AppealLaneResolvedSignal, AppealLaneTelemetryPoint
from tollappeal.srm_telemetry.guardrail_stats import (
    tol_compute_srm_guardrail,
    tol_resolve_point_in_time_signals,
)

from tollappeal.audit_case.contracts import (
    TOL_TELEMETRY_ADMITTED,
    TOL_TELEMETRY_ARRIVED_AFTER,
    TOL_TELEMETRY_SAMPLED_AFTER,
    AuditRankRow,
)


def tol_build_telemetry_basis(
    points: Sequence[AppealLaneTelemetryPoint],
    lane_entries: Sequence[AppealLaneCatalogItem],
    cutoff_at: str,
) -> Dict[str, Any]:
    """按查询时刻截止点构造遥测依据清单。

    截止规则与在线双时点过滤一致：``sampled_at <= cutoff`` 且
    ``arrived_at <= cutoff`` 才允许进入当时依据；晚于查询时刻到达的
    读数单独列入 ``excluded_readings``，绝不出现在信号与护栏统计中。
    """
    admitted: List[AppealLaneTelemetryPoint] = []
    excluded: List[Dict[str, Any]] = []
    late_arrival = False
    for point in points:
        if point.tol_sampled_at <= cutoff_at and point.tol_arrived_at <= cutoff_at:
            admitted.append(point)
            continue
        if point.tol_arrived_at > cutoff_at:
            reason = TOL_TELEMETRY_ARRIVED_AFTER
            late_arrival = True
        else:
            reason = TOL_TELEMETRY_SAMPLED_AFTER
        excluded.append(
            {
                "lane_id": point.lane_id,
                "raw_value": point.tol_obs_val,
                "unit": point.tol_obs_unit,
                "schema_ver": point.tol_schema_ver,
                "sampled_at": point.tol_sampled_at,
                "ingested_at": point.tol_arrived_at,
                "arm": point.tol_exp_arm,
                "exposures": point.tol_arm_impr,
                "failures": point.tol_arm_fail,
                "reason_code": reason,
                "cutoff_at": cutoff_at,
            }
        )

    signals = tol_resolve_point_in_time_signals(lane_entries, list(points), cutoff_at)
    guardrail = tol_compute_srm_guardrail(list(points), cutoff_at)
    return {
        "cutoff_at": cutoff_at,
        "time_rule": "sampled_at <= cutoff AND ingested_at(arrived_at) <= cutoff",
        "admitted_point_count": len(admitted),
        "excluded_point_count": len(excluded),
        "late_arrival_readings_excluded": late_arrival,
        "excluded_readings": excluded,
        "signals": {k: v.serialize_tol_signal() for k, v in sorted(signals.items())},
        "guardrail": guardrail.serialize_tol_guardrail(),
    }


def tol_run_point_in_time_recall(
    terms: Sequence[str],
    snapshot_items: Sequence[AppealLaneCatalogItem],
    visible_ids: Sequence[str],
    zone: str,
    all_masked: bool = False,
    mask_reason: str = "",
) -> AppealLaneRecallResult:
    """用绑定目录快照与当时可见集合重跑双路召回（与在线 M4 同口径）。"""
    vset = set(visible_ids)
    vis_items = [it for it in snapshot_items if it.lane_id in vset]
    return tol_execute_recall(
        tol_vis_items=vis_items,
        tol_qterms=terms,
        tol_tzone=zone or "",
        tol_all_masked=all_masked,
        tol_mreason=mask_reason,
    )


def tol_compute_rank_basis(
    recall_hits: Sequence[AppealLaneRecallHit],
    lane_entries: Sequence[AppealLaneCatalogItem],
    signals: Dict[str, AppealLaneResolvedSignal],
    *,
    limit: int,
    subject_id: str,
    layer: str,
    breaker_tripped: bool,
) -> Tuple[List[AuditRankRow], str, str, List[str]]:
    """对全部召回命中做带阶段标注的排序分解。

    返回 ``(rows, raw_arm, effective_arm, routed_ids)``。口径严格复刻
    ``tol_select_entries``：先做互斥层臂过滤（过滤后非空则只在该臂内），
    再按 RRF 顺序取前 ``limit`` 个进入计分，最后按最终分降序排序得名次。
    """
    imap = {it.lane_id: it for it in lane_entries}
    raw_arm = tol_hash_bucket_arm(subject_id or "anon", layer or "tol_primary")
    eff_arm = "control" if breaker_tripped else raw_arm

    hits = list(recall_hits)
    arm_filtered: List[AppealLaneRecallHit] = []
    arm_kept: List[AppealLaneRecallHit] = []
    for hit in hits:
        meta_arm = str(imap[hit.lane_id].tol_meta.get("arm", eff_arm)) if hit.lane_id in imap else eff_arm
        if meta_arm == eff_arm:
            arm_kept.append(hit)
        else:
            arm_filtered.append(hit)
    pool = arm_kept if arm_kept else hits
    arm_filtered_ids = [h.lane_id for h in arm_filtered] if arm_kept else []

    logits: Dict[str, float] = {
        h.lane_id: (h.tol_rrf * 30.0) + imap[h.lane_id].tol_base_score for h in pool if h.lane_id in imap
    }
    probs_list = tol_stable_softmax([logits[h.lane_id] for h in pool]) if pool else []
    probs: Dict[str, float] = {h.lane_id: probs_list[i] for i, h in enumerate(pool)}

    # 实际进入榜单的集合：与 tol_select_entries 相同的 RRF 顺序截断。
    selected = pool[: max(1, int(limit))] if limit and int(limit) > 0 else pool
    routed_sorted = sorted(selected, key=lambda h: (-(h.tol_rrf * 30.0 + imap[h.lane_id].tol_base_score), h.lane_id))
    routed_rank_map = {h.lane_id: idx + 1 for idx, h in enumerate(routed_sorted)}
    routed_ids = [h.lane_id for h in routed_sorted]
    routed_scores = [logits[h.lane_id] for h in routed_sorted if h.lane_id in logits]
    routed_tail_score = routed_scores[-1] if routed_scores else None
    routed_leader_score = routed_scores[0] if routed_scores else None

    # 全量候选按最终分的顺序（用于分差与“假设全量排序名次”参考）。
    all_scored = sorted(hits, key=lambda h: (-(h.tol_rrf * 30.0 + imap[h.lane_id].tol_base_score), h.lane_id))
    score_rank_all = {h.lane_id: idx + 1 for idx, h in enumerate(all_scored)}
    score_above: Dict[str, Optional[float]] = {}
    for idx, h in enumerate(all_scored):
        if idx == 0:
            score_above[h.lane_id] = None
        else:
            prev = all_scored[idx - 1]
            cur_score = h.tol_rrf * 30.0 + imap[h.lane_id].tol_base_score
            prev_score = prev.tol_rrf * 30.0 + imap[prev.lane_id].tol_base_score
            # 与全量分数序中紧邻的上一名之间的分差（非负）。
            score_above[h.lane_id] = prev_score - cur_score

    recall_rank_map = {h.lane_id: idx + 1 for idx, h in enumerate(sorted(hits, key=lambda h: (-h.tol_rrf, h.lane_id)))}

    rows: List[AuditRankRow] = []
    for hit in hits:
        lane = imap.get(hit.lane_id)
        if lane is None:
            continue
        final_score = hit.tol_rrf * 30.0 + lane.tol_base_score
        is_routed = hit.lane_id in routed_rank_map
        if is_routed:
            stage = "TOL_ROUTED"
        elif arm_kept and hit in arm_filtered:
            stage = "TOL_ARM_MUTEX_FILTERED"
        else:
            pool_index = next((i for i, h in enumerate(pool) if h.lane_id == hit.lane_id), None)
            if pool_index is not None and pool_index >= len(selected):
                stage = "TOL_LIMIT_CUTOFF"
            elif not arm_kept and hit not in pool:
                stage = "TOL_ARM_MUTEX_FILTERED"
            else:
                stage = "TOL_NOT_SELECTED"
        sig = signals.get(hit.lane_id)
        adjacent = score_above.get(hit.lane_id)
        gap_leader = (routed_leader_score - final_score) if routed_leader_score is not None else None
        gap_tail = (routed_tail_score - final_score) if routed_tail_score is not None else None
        rows.append(
            AuditRankRow(
                tol_lane_id=hit.lane_id,
                tol_lane_title=lane.appeal_title,
                tol_plaza_region=lane.plaza_region,
                tol_spec_code=lane.appeal_code,
                tol_recall_rank=recall_rank_map.get(hit.lane_id),
                tol_bm25_score=hit.tol_bm25,
                tol_secondary_score=hit.tol_sec_raw,
                tol_rrf_score=hit.tol_rrf,
                tol_ips_weight=hit.tol_ips,
                tol_matched_terms=hit.tol_matched,
                tol_final_score=final_score,
                tol_calibrated_prob=probs.get(hit.lane_id),
                tol_score_rank_all=score_rank_all.get(hit.lane_id),
                tol_routed_rank=routed_rank_map.get(hit.lane_id),
                tol_included=is_routed,
                tol_exclusion_stage=stage,
                tol_signal_value=sig.tol_canon_val if sig is not None else float(lane.pass_latency_ms),
                tol_signal_source=sig.tol_src_kind if sig is not None else "catalog_fallback",
                tol_adjacent_gap=adjacent,
                tol_gap_to_leader=gap_leader,
                tol_gap_to_routed_tail=gap_tail,
            )
        )
    rows.sort(key=lambda r: (r.tol_routed_rank is None, r.tol_routed_rank if r.tol_routed_rank is not None else 10**9, -r.tol_final_score, r.tol_lane_id))
    return rows, raw_arm, eff_arm, routed_ids
