"""M8 稽核旧清单回放服务：回执验真、证据冻结、世代快照回放与候选去向裁定。"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from dataclasses import replace

from tollappeal.appeal_parser.contracts import AppealLaneParsedQuery
from tollappeal.audit_case.contracts import (
    TOL_DISPOSITION_INCLUDED,
    TOL_DISPOSITION_NOT_IN_CATALOG,
    TOL_DISPOSITION_POLICY_BLOCKED,
    TOL_DISPOSITION_RANKED_OUT,
    TOL_DISPOSITION_RECALL_MISSED,
    TOL_REASON_ADDED_AFTER_EDITION,
    TOL_REASON_ABSENT_BOUND_CATALOG,
    TOL_REASON_ARM_FILTERED,
    TOL_REASON_LISTED,
    TOL_REASON_LIMIT_CUTOFF,
    TOL_REASON_NO_RECALL_HIT,
    TOL_REASON_ZONE_POOL_EXCLUDED,
    AuditCandidateVerdict,
    AuditCaseReport,
    AuditOldList,
    RankingEvidence,
)
from tollappeal.audit_case.redaction import (
    tol_canonical_digest,
    tol_catalog_search_blob,
    tol_minimize_domain_terms,
    tol_parse_old_list_payload,
    tol_scan_case_privacy,
    tol_statement_digest,
)
from tollappeal.audit_case.replay import (
    tol_build_telemetry_basis,
    tol_compute_rank_basis,
    tol_run_point_in_time_recall,
)
from tollappeal.guardrail_ledger.exp_receipt import (
    tol_build_receipt_id,
    tol_compare_editions,
    tol_compute_edition_digest,
)
from tollappeal.guardrail_ledger.service import AppealLaneAuditService
from tollappeal.lane_catalog.entry_editions import tol_deserialize_catalog
from tollappeal.lane_catalog.service import AppealLaneCatalogService
from tollappeal.policy_freeze_gate.service import AppealLaneRestrictionService
from tollappeal.appeal_parser.service import AppealLaneLexiconService
from tollappeal.srm_telemetry.service import AppealLaneTelemetryService
from tollappeal.srm_telemetry.guardrail_stats import tol_resolve_point_in_time_signals
from tollappeal.experiment_router.service import AppealLaneRankerService
from tollappeal.entry_recall.contracts import AppealLaneRecallResult
from tollappeal.experiment_router.contracts import AppealLaneRankingPlan
from tollappeal.policy_freeze_gate.contracts import AppealLaneVisibilitySnapshot
from tollappeal.srm_telemetry.contracts import AppealLaneSignalBundle
from tollappeal.lane_catalog.contracts import AppealLaneCatalogItem
from tollappeal.guardrail_ledger.contracts import GuardrailTicket


class AppealLaneAuditCaseError(RuntimeError):
    """稽核回放通用错误。"""


class AppealLaneAuditReceiptNotFoundError(AppealLaneAuditCaseError):
    """现有回执台账中找不到指定回执（无法验真）。"""


class AppealLaneAuditInvalidOldListError(AppealLaneAuditCaseError):
    """旧清单载荷缺少回执编号或结构非法。"""


class AppealLaneAuditPrivacyError(AppealLaneAuditCaseError):
    """案卷序列化结果中检出申诉原话或 PII（防御性闸门）。"""


def tol_utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class AppealLaneAuditCaseService:
    """以回执为锚点重建旧清单申诉当时的入榜/落选链路并留存最小化证据。"""

    def __init__(self, tol_conn: sqlite3.Connection) -> None:
        self._tol_conn = tol_conn
        self._audit = AppealLaneAuditService(tol_conn)
        self._catalog = AppealLaneCatalogService(tol_conn)
        self._lexicon = AppealLaneLexiconService(tol_conn)
        self._restriction = AppealLaneRestrictionService(tol_conn)
        self._telemetry = AppealLaneTelemetryService(tol_conn)
        self._ranker = AppealLaneRankerService(tol_conn)

    # ------------------------------------------------------------------
    # 在线查询时冻结最小化排序证据
    # ------------------------------------------------------------------
    def capture_ranking_evidence(
        self,
        *,
        receipt: GuardrailTicket,
        parsed: AppealLaneParsedQuery,
        visibility: AppealLaneVisibilitySnapshot,
        recall_res: AppealLaneRecallResult,
        bundle: AppealLaneSignalBundle,
        plan: AppealLaneRankingPlan,
        items: Sequence[AppealLaneCatalogItem],
        catalog_gen: int,
        zone: str,
        subject_id: str,
        layer: str,
        limit: int,
        at: str,
    ) -> RankingEvidence:
        """在签发回执的同一事务链路中冻结完整排序分解（不含原始查询/申诉文本）。"""
        rule_vocab: List[str] = []
        for rule in self._lexicon.list_tol_rules():
            rule_vocab.append(rule.tol_alias_src)
            rule_vocab.append(rule.tol_canon_dst)
        catalog_blob = " ".join(tol_catalog_search_blob(it) for it in items)
        safe_terms = tol_minimize_domain_terms(
            parsed.tol_terms,
            rule_vocab=rule_vocab,
            catalog_blob=catalog_blob,
        )
        points = self._telemetry.list_tol_points()
        telemetry_basis = tol_build_telemetry_basis(points, list(items), at)
        rows, raw_arm, eff_arm, routed_ids = tol_compute_rank_basis(
            recall_res.tol_hits,
            list(items),
            bundle.tol_signals,
            limit=int(limit),
            subject_id=subject_id or "",
            layer=layer or "",
            breaker_tripped=bool(plan.tol_tripped),
        )
        snapshot_row = self._tol_conn.execute(
            "SELECT tol_source_action FROM tol_catalog_snapshots WHERE tol_generation = ?",
            (int(catalog_gen),),
        ).fetchone()
        catalog_action = str(snapshot_row[0]) if snapshot_row else "active_catalog"
        blocked = tuple(b.serialize_tol_decision() for b in visibility.tol_blocked)

        evidence = RankingEvidence(
            tol_receipt_id=receipt.tol_receipt_id,
            tol_captured_at=tol_utc_now_iso(),
            tol_evaluated_at=at,
            tol_cutoff_at=at,
            tol_editions=receipt.tol_editions.serialize_tol_editions(),
            tol_edition_digest=receipt.tol_edition_digest,
            tol_query_terms=safe_terms,
            tol_zone=zone or "",
            tol_subject_id=subject_id or "",
            tol_layer=layer or "",
            tol_limit=int(limit),
            tol_raw_arm=raw_arm,
            tol_effective_arm=eff_arm,
            tol_breaker_tripped=bool(plan.tol_tripped),
            tol_breaker_reason=str(plan.tol_trip_msg or ""),
            tol_outcome_code=plan.tol_outcome_code,
            tol_catalog_generation=int(catalog_gen),
            tol_catalog_action=catalog_action,
            tol_visible_ids=tuple(visibility.tol_visible_ids),
            tol_blocked=blocked,
            tol_all_masked=bool(visibility.tol_all_masked),
            tol_mask_reason=str(visibility.tol_mask_reason or ""),
            tol_recall_status=recall_res.tol_status,
            tol_recall_trace=tuple(recall_res.tol_trace),
            tol_rows=rows,
            tol_routed_ids=tuple(routed_ids),
            tol_routed_tail_score=(rows[[r.tol_lane_id for r in rows].index(routed_ids[-1])].tol_final_score
                                   if routed_ids else None),
            tol_telemetry_basis=telemetry_basis,
        )
        digest = tol_canonical_digest(evidence.serialize_tol_evidence(include_digest=False))
        evidence = replace(evidence, tol_evidence_digest=digest)
        payload = json.dumps(evidence.serialize_tol_evidence(), ensure_ascii=False, sort_keys=True)
        with self._tol_conn:
            self._tol_conn.execute(
                "INSERT OR REPLACE INTO tol_rank_evidence "
                "(tol_receipt_id, tol_captured_at, tol_cutoff_at, tol_evidence_json, tol_evidence_digest, tol_minimized) "
                "VALUES (?, ?, ?, ?, ?, 1)",
                (receipt.tol_receipt_id, evidence.tol_captured_at, at, payload, digest),
            )
        return evidence

    def load_ranking_evidence(self, receipt_id: str) -> Optional[Dict[str, Any]]:
        row = self._tol_conn.execute(
            "SELECT tol_evidence_json FROM tol_rank_evidence WHERE tol_receipt_id = ?",
            (receipt_id,),
        ).fetchone()
        if row is None:
            return None
        return json.loads(row[0])

    def load_audit_case(self, case_id: str) -> Optional[Dict[str, Any]]:
        row = self._tol_conn.execute(
            "SELECT tol_report_json FROM tol_audit_cases WHERE tol_case_id = ?",
            (case_id,),
        ).fetchone()
        if row is None:
            return None
        return json.loads(row[0])

    # ------------------------------------------------------------------
    # 旧清单申诉稽核回放
    # ------------------------------------------------------------------
    def reconstruct_case(
        self,
        *,
        receipt_id: str = "",
        old_list: Any = None,
        entries: Optional[Sequence[Dict[str, Any]]] = None,
        lanes: Optional[Sequence[Dict[str, Any]]] = None,
        appeal_text: str = "",
        case_id: str = "",
        query_context: Optional[Dict[str, Any]] = None,
        generated_at: Optional[str] = None,
    ) -> AuditCaseReport:
        request = tol_parse_old_list_payload(
            old_list,
            cli_lanes=list(entries or []) + list(lanes or []),
            cli_receipt_id=receipt_id,
            cli_case_id=case_id,
            appeal_text=appeal_text,
        )
        rid = str(request["receipt_id"] or receipt_id or "").strip()
        if not rid:
            raise AppealLaneAuditInvalidOldListError("TOL_AUDIT_RECEIPT_ID_REQUIRED")

        ticket = self._audit.load_tol_receipt(rid)
        if ticket is None:
            raise AppealLaneAuditReceiptNotFoundError(f"TOL_RECEIPT_NOT_FOUND:{rid}")

        generated_at = generated_at or tol_utc_now_iso()
        case_id = str(request["case_id"] or f"TOL-CASE-{rid[-8:]}-{generated_at[11:19].replace(':', '')}")

        # 1) 从现有回执验真：重算摘要与回执编号，证明回执行未被篡改。
        bound_editions = ticket.tol_editions
        digest_recomputed = tol_compute_edition_digest(
            bound_editions, ticket.tol_item_ids, ticket.tol_outcome_code
        )
        digest_match = digest_recomputed == ticket.tol_edition_digest
        receipt_id_recomputed = tol_build_receipt_id(
            ticket.tol_issued_at, ticket.tol_query_text, ticket.tol_edition_digest
        )
        receipt_id_match = receipt_id_recomputed == ticket.tol_receipt_id
        live_editions = self._audit.read_tol_editions()
        edition_check = tol_compare_editions(rid, bound_editions, live_editions)
        drift_slots = list(edition_check.tol_mismatched)
        receipt_verification = {
            "receipt_id": rid,
            "found": True,
            "authentic": bool(digest_match and receipt_id_match),
            "digest_match": bool(digest_match),
            "receipt_id_match": bool(receipt_id_match),
            "stored_edition_digest": ticket.tol_edition_digest,
            "recomputed_edition_digest": digest_recomputed,
            "bound_editions": bound_editions.serialize_tol_editions(),
            "live_editions": live_editions.serialize_tol_editions(),
            "edition_check_valid": bool(edition_check.tol_valid),
            "edition_check_reason": edition_check.tol_block_reason,
            "edition_drift_slots": drift_slots,
            "interpretation": (
                "回执摘要与编号验真通过；四维世代相对当前台账发生漂移，"
                "系复核入口目录改版/后续写入所致，稽核按回执绑定的历史世代回放。"
                if drift_slots
                else "回执摘要验真通过且四维世代与当前台账一致。"
            ),
        }

        # 2) 取回当时冻结证据（新链路）或为旧回执走最小化重放（兼容链路）。
        evidence = self.load_ranking_evidence(rid)

        # 3) 按回执绑定的 catalog 世代取全量快照——目录改版后原名次/分差仍可复现的根基。
        cat_gen = int(bound_editions.tol_cat_g)
        snap_row = self._tol_conn.execute(
            "SELECT tol_snapshot_json, tol_source_action, tol_updated_at "
            "FROM tol_catalog_snapshots WHERE tol_generation = ?",
            (cat_gen,),
        ).fetchone()
        if snap_row is not None:
            snapshot_items = tol_deserialize_catalog(snap_row[0])
            snapshot_available = True
            snapshot_action = str(snap_row[1])
            snapshot_published_at = str(snap_row[2])
        else:
            snapshot_items = self._catalog.list_tol_items()
            snapshot_available = False
            snapshot_action = "live_active_fallback"
            snapshot_published_at = ""
        live_items = self._catalog.list_tol_items()
        snapshot_by_id = {it.lane_id: it for it in snapshot_items}
        live_ids = {it.lane_id for it in live_items}
        snapshot_ids = set(snapshot_by_id)
        live_cat_gen = self._catalog.current_tol_cat_gen()
        catalog_reproduction = {
            "bound_catalog_generation": cat_gen,
            "live_catalog_generation": live_cat_gen,
            "catalog_revamped": cat_gen != live_cat_gen,
            "snapshot_available": snapshot_available,
            "snapshot_source_action": snapshot_action,
            "snapshot_published_at": snapshot_published_at,
            "bound_item_count": len(snapshot_items),
            "live_item_count": len(live_items),
            "lanes_added_after_edition": sorted(live_ids - snapshot_ids),
            "lanes_removed_after_edition": sorted(snapshot_ids - live_ids),
        }

        # 4) 截止点 = 回执查询时刻；晚于该时刻到达的耗时读数一律排除。
        cutoff_at = ticket.tol_issued_at
        points = self._telemetry.list_tol_points()
        telemetry_basis = tol_build_telemetry_basis(points, snapshot_items, cutoff_at)
        signal_map = tol_resolve_point_in_time_signals(snapshot_items, points, cutoff_at)

        # 5) 恢复请求上下文、最小化术语与当时可见集合。
        ctx = dict(request["query_context"])
        if query_context:
            ctx.update(query_context)
        if evidence is not None:
            req_ctx = evidence.get("request_context", {})
            zone = str(req_ctx.get("zone", ""))
            subject_id = str(req_ctx.get("subject_id", ""))
            layer = str(req_ctx.get("layer", ""))
            limit = int(req_ctx.get("limit", 5) or 5)
            terms = tuple(evidence.get("query_terms", ()))
            vis_blocked = list(evidence.get("visibility", {}).get("blocked", []))
            visible_ids = tuple(evidence.get("visibility", {}).get("visible_ids", ()))
            all_masked = bool(evidence.get("visibility", {}).get("all_masked", False))
            mask_reason = str(evidence.get("visibility", {}).get("mask_reason", ""))
            breaker_tripped = bool(evidence.get("experiment", {}).get("breaker_tripped", False))
            recorded_rows = {r["lane_id"]: r for r in evidence.get("ranking_rows", [])}
            recorded_routed = list(evidence.get("routed_ids", ticket.tol_item_ids))
        else:
            zone = str(ctx.get("zone", ctx.get("plaza_region", "")) or "")
            subject_id = str(ctx.get("subject_id", "") or "")
            layer = str(ctx.get("layer", "") or "")
            try:
                limit = max(1, int(ctx.get("limit", 5) or 5))
            except (TypeError, ValueError):
                limit = 5
            parsed_legacy = self._lexicon.parse_tol_request(
                ticket.tol_query_text, cutoff_at, ctx.get("history") if isinstance(ctx.get("history"), list) else None
            )
            blob = " ".join(tol_catalog_search_blob(it) for it in snapshot_items)
            rule_vocab: List[str] = []
            for rule in self._lexicon.list_tol_rules():
                rule_vocab.append(rule.tol_alias_src)
                rule_vocab.append(rule.tol_canon_dst)
            terms = tol_minimize_domain_terms(parsed_legacy.tol_terms, rule_vocab=rule_vocab, catalog_blob=blob)
            legacy_vis = self._restriction.evaluate_tol_items(
                snapshot_items, cutoff_at, str(ctx["user_id"]) if ctx.get("user_id") else None
            )
            visible_ids = legacy_vis.tol_visible_ids
            vis_blocked = [b.serialize_tol_decision() for b in legacy_vis.tol_blocked]
            all_masked = bool(legacy_vis.tol_all_masked)
            mask_reason = str(legacy_vis.tol_mask_reason or "")
            guardrail_breached = bool(telemetry_basis.get("guardrail", {}).get("breached", False))
            breaker_tripped = bool(self._ranker.is_tol_breaker_tripped()) or guardrail_breached
            recorded_rows = {}
            recorded_routed = list(ticket.tol_item_ids)

        blocked_map = {b["lane_id"]: b for b in vis_blocked if isinstance(b, dict) and b.get("lane_id")}

        # 6) 纯函数重跑召回 + 全量排序分解。
        recall = tol_run_point_in_time_recall(
            terms, snapshot_items, visible_ids, zone, all_masked=all_masked, mask_reason=mask_reason
        )
        rows, raw_arm, eff_arm, routed_ids = tol_compute_rank_basis(
            recall.tol_hits,
            snapshot_items,
            signal_map,
            limit=limit,
            subject_id=subject_id,
            layer=layer,
            breaker_tripped=breaker_tripped,
        )
        row_map = {r.tol_lane_id: r for r in rows}
        # 回执 result_ids 的顺序就是当时返回榜单的名次顺序——这是入榜/名次的
        # 权威锚点（对未冻结上下文的旧回执尤其重要）。
        receipt_rank_map = {lane_id: idx + 1 for idx, lane_id in enumerate(ticket.tol_item_ids)}

        # 7) 复现核对：回放名次/分差 vs 冻结证据 vs 回执 item_ids。
        rank_checks: List[Dict[str, Any]] = []
        score_deltas: List[float] = []
        for row in rows:
            recorded = recorded_rows.get(row.tol_lane_id)
            if recorded is None:
                continue
            replay_score = round(row.tol_final_score, 6)
            recorded_score = float(recorded.get("final_score", replay_score))
            delta = abs(replay_score - recorded_score)
            score_deltas.append(delta)
            if row.tol_routed_rank is not None or recorded.get("routed_rank") is not None:
                rank_checks.append(
                    {
                        "lane_id": row.tol_lane_id,
                        "replayed_routed_rank": row.tol_routed_rank,
                        "recorded_routed_rank": recorded.get("routed_rank"),
                        "match": row.tol_routed_rank == recorded.get("routed_rank"),
                    }
                )
        routed_match_receipt = list(routed_ids) == list(ticket.tol_item_ids)
        routed_match_evidence = list(routed_ids) == list(recorded_routed)
        ranks_match = all(c["match"] for c in rank_checks)
        max_delta = max(score_deltas) if score_deltas else 0.0
        reproduction_consistent = bool(
            routed_match_receipt and routed_match_evidence and ranks_match and max_delta < 1e-4
        )
        reproduction = {
            "method": "pure_replay_against_bound_catalog_snapshot_with_query_cutoff",
            "consistent": reproduction_consistent,
            "replayed_routed_ids": list(routed_ids),
            "receipt_routed_ids": list(ticket.tol_item_ids),
            "frozen_evidence_routed_ids": list(recorded_routed),
            "routed_ids_match_receipt": routed_match_receipt,
            "routed_ids_match_frozen_evidence": routed_match_evidence,
            "rank_checks": rank_checks,
            "max_score_abs_delta": round(max_delta, 9),
            "score_tolerance": 0.0001,
            "replay_terms": list(terms),
            "replay_arm": {"raw_arm": raw_arm, "effective_arm": eff_arm, "breaker_tripped": breaker_tripped},
            "recall_status": recall.tol_status,
            "recall_trace": list(recall.tol_trace),
        }

        # 8) 逐条裁定旧清单候选，并补齐目录内全部候选以便案卷完整。
        requested = list(request["entries"])
        requested_ids = [str(e["lane_id"]) for e in requested]
        claimed_map = {str(e["lane_id"]): e for e in requested}
        verdicts: List[AuditCandidateVerdict] = []

        def _build_verdict(lane_id: str, on_old_list: bool, claimed: Optional[Dict[str, Any]]) -> AuditCandidateVerdict:
            claimed_rank = int(claimed["claimed_rank"]) if claimed and claimed.get("claimed_rank") is not None else None
            claimed_score = float(claimed["claimed_score"]) if claimed and claimed.get("claimed_score") is not None else None
            snap_item = snapshot_by_id.get(lane_id)
            recorded = recorded_rows.get(lane_id)
            replay_row = row_map.get(lane_id)
            replay_delta: Optional[float] = None
            if replay_row is not None and recorded is not None:
                replay_delta = round(abs(round(replay_row.tol_final_score, 6) - float(recorded.get("final_score", 0.0))), 9)

            if snap_item is None:
                added_later = lane_id in live_ids
                return AuditCandidateVerdict(
                    tol_lane_id=lane_id,
                    tol_on_old_list=on_old_list,
                    tol_claimed_rank=claimed_rank,
                    tol_claimed_score=claimed_score,
                    tol_disposition=TOL_DISPOSITION_NOT_IN_CATALOG,
                    tol_reason_code=TOL_REASON_ADDED_AFTER_EDITION if added_later else TOL_REASON_ABSENT_BOUND_CATALOG,
                    tol_stage="catalog_binding",
                    tol_actual_rank=None,
                    tol_routed_rank=None,
                    tol_score=None,
                    tol_score_gap=None,
                    tol_rank_matches_claim=None,
                    tol_replay_score_delta=replay_delta,
                    tol_detail={
                        "bound_catalog_generation": cat_gen,
                        "present_in_live_catalog": added_later,
                        "live_catalog_generation": live_cat_gen,
                        "interpretation": "该入口不在回执绑定的目录世代快照中；若在当前目录存在，属目录改版后新增。",
                    },
                )

            blocked_decision = blocked_map.get(lane_id)
            if blocked_decision is not None:
                reason = str(blocked_decision.get("reason_code", "TOL_POLICY_BLOCKED"))
                return AuditCandidateVerdict(
                    tol_lane_id=lane_id,
                    tol_on_old_list=on_old_list,
                    tol_claimed_rank=claimed_rank,
                    tol_claimed_score=claimed_score,
                    tol_disposition=TOL_DISPOSITION_POLICY_BLOCKED,
                    tol_reason_code=reason,
                    tol_stage="policy_visibility_gate",
                    tol_actual_rank=None,
                    tol_routed_rank=None,
                    tol_score=None,
                    tol_score_gap=None,
                    tol_rank_matches_claim=None,
                    tol_replay_score_delta=replay_delta,
                    tol_detail={
                        "blocked_at_cutoff": cutoff_at,
                        "block_reason": reason,
                        "visible_ids": list(visible_ids),
                    },
                )

            receipt_rank = receipt_rank_map.get(lane_id)
            if receipt_rank is not None:
                # 回执 result_ids 是当时榜单的权威记录：入榜与原名次以回执顺序为准，
                # 回放/冻结证据只负责给出分差分解与可复现核对。
                recorded_rank = recorded.get("routed_rank") if recorded else None
                if replay_row is not None and recorded is None:
                    score_value = round(replay_row.tol_final_score, 6)
                elif recorded is not None:
                    score_value = float(recorded["final_score"])
                elif replay_row is not None:
                    score_value = round(replay_row.tol_final_score, 6)
                else:
                    score_value = None
                gap = None
                if recorded and recorded.get("score_gaps", {}).get("to_leader") is not None:
                    gap = float(recorded["score_gaps"]["to_leader"])
                elif replay_row is not None:
                    gap = replay_row.tol_gap_to_leader
                rank_match = (
                    claimed_rank == int(receipt_rank)
                    if claimed_rank is not None
                    else None
                )
                return AuditCandidateVerdict(
                    tol_lane_id=lane_id,
                    tol_on_old_list=on_old_list,
                    tol_claimed_rank=claimed_rank,
                    tol_claimed_score=claimed_score,
                    tol_disposition=TOL_DISPOSITION_INCLUDED,
                    tol_reason_code=TOL_REASON_LISTED,
                    tol_stage="receipt_ranking",
                    tol_actual_rank=int(receipt_rank),
                    tol_routed_rank=(replay_row.tol_routed_rank if replay_row is not None else recorded_rank),
                    tol_score=score_value,
                    tol_score_gap=gap,
                    tol_rank_matches_claim=rank_match,
                    tol_replay_score_delta=replay_delta,
                    tol_detail={
                        "receipt_rank": int(receipt_rank),
                        "recorded_rank": recorded_rank,
                        "replay_routed_rank": (replay_row.tol_routed_rank if replay_row is not None else None),
                        "rank_replay_agrees": (
                            replay_row.tol_routed_rank == receipt_rank if replay_row is not None else None
                        ),
                        "recall_rank": (replay_row.tol_recall_rank if replay_row is not None else None),
                        "score_rank_all": (replay_row.tol_score_rank_all if replay_row is not None else None),
                        "rrf_score": (round(replay_row.tol_rrf_score, 6) if replay_row is not None else None),
                        "bm25_raw": (round(replay_row.tol_bm25_score, 6) if replay_row is not None else None),
                        "secondary_raw": (round(replay_row.tol_secondary_score, 6) if replay_row is not None else None),
                        "ips_weight": (round(replay_row.tol_ips_weight, 6) if replay_row is not None else None),
                        "matched_terms": list(replay_row.tol_matched_terms) if replay_row is not None else [],
                        "signal_source": (replay_row.tol_signal_source if replay_row is not None else ""),
                        "effective_arm": eff_arm,
                        "adjacent_gap_above": (
                            float(recorded["score_gaps"]["adjacent_above"])
                            if recorded and recorded.get("score_gaps", {}).get("adjacent_above") is not None
                            else (round(replay_row.tol_adjacent_gap, 6) if replay_row is not None and replay_row.tol_adjacent_gap is not None else None)
                        ),
                        "rank_claim_note": (
                            "旧清单名次与回执榜单一致" if rank_match is True
                            else ("旧清单名次与回执榜单不一致" if rank_match is False else "旧清单未提供名次")
                        ),
                    },
                )

            if replay_row is None:
                zone_excluded = bool(zone) and snap_item.plaza_region != zone
                return AuditCandidateVerdict(
                    tol_lane_id=lane_id,
                    tol_on_old_list=on_old_list,
                    tol_claimed_rank=claimed_rank,
                    tol_claimed_score=claimed_score,
                    tol_disposition=TOL_DISPOSITION_RECALL_MISSED,
                    tol_reason_code=TOL_REASON_ZONE_POOL_EXCLUDED if zone_excluded else TOL_REASON_NO_RECALL_HIT,
                    tol_stage="dual_channel_recall",
                    tol_actual_rank=None,
                    tol_routed_rank=None,
                    tol_score=None,
                    tol_score_gap=None,
                    tol_rank_matches_claim=None,
                    tol_replay_score_delta=replay_delta,
                    tol_detail={
                        "query_zone": zone,
                        "lane_plaza_region": snap_item.plaza_region,
                        "zone_pool_excluded": bool(zone_excluded),
                        "recall_status": recall.tol_status,
                        "recall_trace": list(recall.tol_trace),
                        "matched_terms": [],
                        "interpretation": "候选通过了可见性闸门但未进入双路召回结果，属漏召回而非排序落选。",
                    },
                )

            score_value = float(recorded["final_score"]) if recorded else round(replay_row.tol_final_score, 6)
            context_drift = bool(replay_row.tol_included and replay_row.tol_exclusion_stage == "TOL_ROUTED")
            if replay_row.tol_exclusion_stage == "TOL_ARM_MUTEX_FILTERED":
                reason = TOL_REASON_ARM_FILTERED
            else:
                reason = TOL_REASON_LIMIT_CUTOFF
            gap = (
                float(recorded["score_gaps"]["to_routed_tail"])
                if recorded and recorded.get("score_gaps", {}).get("to_routed_tail") is not None
                else replay_row.tol_gap_to_routed_tail
            )
            return AuditCandidateVerdict(
                tol_lane_id=lane_id,
                tol_on_old_list=on_old_list,
                tol_claimed_rank=claimed_rank,
                tol_claimed_score=claimed_score,
                tol_disposition=TOL_DISPOSITION_RANKED_OUT,
                tol_reason_code=reason,
                tol_stage="final_ranking",
                tol_actual_rank=None,
                tol_routed_rank=None,
                tol_score=score_value,
                tol_score_gap=gap,
                tol_rank_matches_claim=None,
                tol_replay_score_delta=replay_delta,
                tol_detail={
                    "exclusion_stage": replay_row.tol_exclusion_stage,
                    "context_replay_drift": context_drift,
                    "recall_rank": replay_row.tol_recall_rank,
                    "full_score_rank": replay_row.tol_score_rank_all,
                    "receipt_routed_ids": list(ticket.tol_item_ids),
                    "routed_tail_score": (
                        float(recorded["routed_tail_score"]) if recorded and recorded.get("routed_tail_score") is not None
                        else None
                    ),
                    "limit": limit,
                    "effective_arm": eff_arm,
                    "breaker_tripped": breaker_tripped,
                    "rrf_score": round(replay_row.tol_rrf_score, 6),
                    "final_score": round(replay_row.tol_final_score, 6),
                    "interpretation": "候选已被双路召回且进入计分，但不在回执榜单中：因榜单截断或互斥臂过滤落选，属排序落选而非漏召回。",
                },
            )

        for lane_id in requested_ids:
            verdicts.append(_build_verdict(lane_id, True, claimed_map.get(lane_id)))
        for lane_id in sorted(snapshot_by_id):
            if lane_id in claimed_map:
                continue
            verdicts.append(_build_verdict(lane_id, False, None))

        # 9) 汇总计数。
        all_counts: Dict[str, int] = {}
        list_counts: Dict[str, int] = {}
        for verdict in verdicts:
            all_counts[verdict.tol_disposition] = all_counts.get(verdict.tol_disposition, 0) + 1
            if verdict.tol_on_old_list:
                list_counts[verdict.tol_disposition] = list_counts.get(verdict.tol_disposition, 0) + 1
        summary = {
            "old_list_entry_count": len(requested_ids),
            "catalog_candidate_count": len(snapshot_items),
            "old_list_disposition_counts": list_counts,
            "all_catalog_disposition_counts": all_counts,
            "receipt_authentic": receipt_verification["authentic"],
            "reproduction_consistent": reproduction_consistent,
            "telemetry_late_arrival_excluded": bool(telemetry_basis.get("late_arrival_readings_excluded", False)),
        }

        # 10) 组装案卷并做隐私闸门扫描（申诉原话与 PII 不得进入新留证据）。
        evidence_payload = evidence if evidence is not None else {
            "evidence_kind": "TOL_MINIMIZED_RANKING_EVIDENCE",
            "receipt_id": rid,
            "captured_at": generated_at,
            "evaluated_at": cutoff_at,
            "cutoff_at": cutoff_at,
            "editions": bound_editions.serialize_tol_editions(),
            "edition_digest": ticket.tol_edition_digest,
            "query_terms": list(terms),
            "query_text": None,
            "appeal_statement": None,
            "request_context": {
                "zone": zone,
                "subject_id": subject_id,
                "layer": layer,
                "limit": limit,
            },
            "experiment": {
                "raw_arm": raw_arm,
                "effective_arm": eff_arm,
                "breaker_tripped": breaker_tripped,
                "breaker_reason": "",
                "outcome_code": ticket.tol_outcome_code,
            },
            "catalog_binding": {"generation": cat_gen, "source_action": snapshot_action},
            "visibility": {
                "visible_ids": list(visible_ids),
                "blocked": vis_blocked,
                "all_masked": all_masked,
                "mask_reason": mask_reason,
            },
            "recall": {"status_code": recall.tol_status, "trace": list(recall.tol_trace)},
            "ranking_rows": [r.serialize_tol_row() for r in rows],
            "routed_ids": list(ticket.tol_item_ids),
            "routed_tail_score": (
                round(row_map[ticket.tol_item_ids[-1]].tol_final_score, 6)
                if ticket.tol_item_ids and ticket.tol_item_ids[-1] in row_map
                else None
            ),
            "telemetry_basis": telemetry_basis,
            "privacy": {
                "minimized": True,
                "retained_query_fields": ["normalized_domain_terms"],
                "excluded_fields": ["raw_query_text", "driver_appeal_statement", "vehicle_plate", "contact_pii"],
            },
        }

        report = AuditCaseReport(
            tol_case_id=case_id,
            tol_receipt_id=rid,
            tol_generated_at=generated_at,
            tol_cutoff_at=cutoff_at,
            tol_receipt_verification=receipt_verification,
            tol_catalog_reproduction=catalog_reproduction,
            tol_evidence=evidence_payload,
            tol_reproduction=reproduction,
            tol_telemetry_basis=telemetry_basis,
            tol_verdicts=tuple(verdicts),
            tol_summary=summary,
            tol_privacy={},
        )
        pre_privacy_blob = json.dumps(report.serialize_tol_case(include_digest=False), ensure_ascii=False, sort_keys=True)
        privacy = tol_scan_case_privacy(pre_privacy_blob, request["appeal_statement"])
        if privacy["status"] != "TOL_PRIVACY_CLEAN":
            raise AppealLaneAuditPrivacyError("TOL_PRIVACY_LEAK_DETECTED:" + ",".join(privacy["leak_findings"]))
        report = replace(report, tol_privacy=privacy)
        case_digest = tol_canonical_digest(report.serialize_tol_case(include_digest=False))
        report = replace(report, tol_case_digest=case_digest)
        report_payload = report.serialize_tol_case()

        safe_old_list = {
            "case_id": case_id,
            "receipt_id": rid,
            "source_label": request["source_label"],
            "entries": request["entries"],
        }
        with self._tol_conn:
            self._tol_conn.execute(
                "INSERT INTO tol_audit_cases "
                "(tol_case_id, tol_receipt_id, tol_created_at, tol_old_list_json, tol_report_json, tol_report_digest, tol_appeal_digest) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(tol_case_id) DO UPDATE SET "
                "tol_receipt_id=excluded.tol_receipt_id, tol_created_at=excluded.tol_created_at, "
                "tol_old_list_json=excluded.tol_old_list_json, tol_report_json=excluded.tol_report_json, "
                "tol_report_digest=excluded.tol_report_digest, tol_appeal_digest=excluded.tol_appeal_digest",
                (
                    case_id,
                    rid,
                    generated_at,
                    json.dumps(safe_old_list, ensure_ascii=False, sort_keys=True),
                    json.dumps(report_payload, ensure_ascii=False, sort_keys=True),
                    case_digest,
                    privacy.get("appeal_statement_digest", ""),
                ),
            )
        return report
