"""M8 稽核旧清单回放与最小化排序证据契约。

面向稽核运营师处理“司机持旧清单申诉”的场景：以既有回执为验真锚点，
按当时绑定的四维世代与查询时刻截止点重建入榜/落选链路，并只留存
归一化货类术语与分值分解，绝不写入司机申诉原话或车货 PII。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple

#: 候选在当时链路上的处置类别（稽核结论枚举）。
TOL_DISPOSITION_INCLUDED = "included"
TOL_DISPOSITION_RANKED_OUT = "ranked_out"
TOL_DISPOSITION_RECALL_MISSED = "recall_missed"
TOL_DISPOSITION_POLICY_BLOCKED = "policy_blocked"
TOL_DISPOSITION_NOT_IN_CATALOG = "not_in_catalog"

TOL_DISPOSITION_LABELS: Dict[str, str] = {
    TOL_DISPOSITION_INCLUDED: "入榜",
    TOL_DISPOSITION_RANKED_OUT: "排序落选",
    TOL_DISPOSITION_RECALL_MISSED: "漏召回",
    TOL_DISPOSITION_POLICY_BLOCKED: "政策或时段拦截",
    TOL_DISPOSITION_NOT_IN_CATALOG: "回执世代目录缺失",
}

#: 更细的排除/拦截原因码。
TOL_REASON_LISTED = "TOL_LISTED_IN_RECEIPT"
TOL_REASON_LIMIT_CUTOFF = "TOL_RANK_CUTOFF_BY_LIMIT"
TOL_REASON_ARM_FILTERED = "TOL_MUTEX_ARM_FILTERED"
TOL_REASON_NO_RECALL_HIT = "TOL_RECALL_NO_DUAL_CHANNEL_HIT"
TOL_REASON_ZONE_POOL_EXCLUDED = "TOL_RECALL_ZONE_POOL_EXCLUDED"
TOL_REASON_ABSENT_BOUND_CATALOG = "TOL_LANE_ABSENT_AT_BOUND_CATALOG"
TOL_REASON_ADDED_AFTER_EDITION = "TOL_LANE_ADDED_AFTER_RECEIPT_EDITION"

#: 遥测截止点分类码。
TOL_TELEMETRY_ADMITTED = "TOL_TELEMETRY_ADMITTED"
TOL_TELEMETRY_ARRIVED_AFTER = "TOL_TELEMETRY_ARRIVED_AFTER_CUTOFF"
TOL_TELEMETRY_SAMPLED_AFTER = "TOL_TELEMETRY_SAMPLED_AFTER_CUTOFF"


@dataclass(frozen=True)
class AuditOldListEntry:
    """旧清单上的一行：候选入口与司机持有的名次（可空）。"""

    tol_lane_id: str
    tol_claimed_rank: Optional[int] = None
    tol_claimed_score: Optional[float] = None
    tol_claimed_title: str = ""

    def serialize_tol_entry(self) -> Dict[str, Any]:
        return {
            "lane_id": self.tol_lane_id,
            "claimed_rank": self.tol_claimed_rank,
            "claimed_score": (round(self.tol_claimed_score, 6) if self.tol_claimed_score is not None else None),
            "claimed_title": self.tol_claimed_title,
        }


@dataclass(frozen=True)
class AuditOldList:
    """司机提交的旧清单申诉包。

    ``tol_appeal_statement`` 是司机申诉原话，仅用于隐私扫描与指纹摘要，
    任何持久化证据/案卷都不得包含其原文。
    """

    tol_case_id: str
    tol_receipt_id: str = ""
    tol_entries: Tuple[AuditOldListEntry, ...] = field(default_factory=tuple)
    tol_appeal_statement: str = ""
    tol_query_context: Dict[str, Any] = field(default_factory=dict)
    tol_source_label: str = "old_list"

    def sanitize_tol_dict(self) -> Dict[str, Any]:
        """返回可入案卷的最小旧清单结构（剔除申诉原话与自由文本备注）。"""
        return {
            "case_id": self.tol_case_id,
            "receipt_id": self.tol_receipt_id,
            "source_label": self.tol_source_label,
            "entries": [e.serialize_tol_entry() for e in self.tol_entries],
        }


@dataclass(frozen=True)
class AuditRankRow:
    """单个候选在当时完整排序基线上的分值与名次分解（可复现证据行）。"""

    tol_lane_id: str
    tol_lane_title: str
    tol_plaza_region: str
    tol_spec_code: str
    tol_recall_rank: Optional[int]
    tol_bm25_score: float
    tol_secondary_score: float
    tol_rrf_score: float
    tol_ips_weight: float
    tol_matched_terms: Tuple[str, ...]
    tol_final_score: float
    tol_calibrated_prob: Optional[float]
    tol_score_rank_all: Optional[int]
    tol_routed_rank: Optional[int]
    tol_included: bool
    tol_exclusion_stage: str
    tol_signal_value: float
    tol_signal_source: str
    tol_adjacent_gap: Optional[float]
    tol_gap_to_leader: Optional[float]
    tol_gap_to_routed_tail: Optional[float]

    def serialize_tol_row(self) -> Dict[str, Any]:
        return {
            "lane_id": self.tol_lane_id,
            "title": self.tol_lane_title,
            "plaza_region": self.tol_plaza_region,
            "spec_code": self.tol_spec_code,
            "recall_rank": self.tol_recall_rank,
            "bm25_raw": round(self.tol_bm25_score, 6),
            "secondary_raw": round(self.tol_secondary_score, 6),
            "rrf_score": round(self.tol_rrf_score, 6),
            "ips_weight": round(self.tol_ips_weight, 6),
            "matched_terms": list(self.tol_matched_terms),
            "final_score": round(self.tol_final_score, 6),
            "calibrated_prob": (round(self.tol_calibrated_prob, 6) if self.tol_calibrated_prob is not None else None),
            "score_rank_all": self.tol_score_rank_all,
            "routed_rank": self.tol_routed_rank,
            "included": self.tol_included,
            "exclusion_stage": self.tol_exclusion_stage,
            "signal": {
                "value": round(self.tol_signal_value, 6),
                "unit": "ms",
                "source": self.tol_signal_source,
            },
            "score_gaps": {
                "adjacent_above": (round(self.tol_adjacent_gap, 6) if self.tol_adjacent_gap is not None else None),
                "to_leader": (round(self.tol_gap_to_leader, 6) if self.tol_gap_to_leader is not None else None),
                "to_routed_tail": (round(self.tol_gap_to_routed_tail, 6) if self.tol_gap_to_routed_tail is not None else None),
            },
        }


@dataclass(frozen=True)
class RankingEvidence:
    """查询当时冻结的最小化排序证据（绑定回执与四维世代）。"""

    tol_receipt_id: str
    tol_captured_at: str
    tol_evaluated_at: str
    tol_cutoff_at: str
    tol_editions: Dict[str, int]
    tol_edition_digest: str
    tol_query_terms: Tuple[str, ...]
    tol_zone: str
    tol_subject_id: str
    tol_layer: str
    tol_limit: int
    tol_raw_arm: str
    tol_effective_arm: str
    tol_breaker_tripped: bool
    tol_breaker_reason: str
    tol_outcome_code: str
    tol_catalog_generation: int
    tol_catalog_action: str
    tol_visible_ids: Tuple[str, ...]
    tol_blocked: Tuple[Dict[str, Any], ...]
    tol_all_masked: bool
    tol_mask_reason: str
    tol_recall_status: str
    tol_recall_trace: Tuple[str, ...]
    tol_rows: Tuple[AuditRankRow, ...]
    tol_routed_ids: Tuple[str, ...]
    tol_routed_tail_score: Optional[float]
    tol_telemetry_basis: Dict[str, Any]
    tol_evidence_digest: str = ""

    def serialize_tol_evidence(self, include_digest: bool = True) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "evidence_kind": "TOL_MINIMIZED_RANKING_EVIDENCE",
            "receipt_id": self.tol_receipt_id,
            "captured_at": self.tol_captured_at,
            "evaluated_at": self.tol_evaluated_at,
            "cutoff_at": self.tol_cutoff_at,
            "editions": dict(self.tol_editions),
            "edition_digest": self.tol_edition_digest,
            "query_terms": list(self.tol_query_terms),
            "query_text": None,
            "appeal_statement": None,
            "request_context": {
                "zone": self.tol_zone,
                "subject_id": self.tol_subject_id,
                "layer": self.tol_layer,
                "limit": self.tol_limit,
            },
            "experiment": {
                "raw_arm": self.tol_raw_arm,
                "effective_arm": self.tol_effective_arm,
                "breaker_tripped": self.tol_breaker_tripped,
                "breaker_reason": self.tol_breaker_reason,
                "outcome_code": self.tol_outcome_code,
            },
            "catalog_binding": {
                "generation": self.tol_catalog_generation,
                "source_action": self.tol_catalog_action,
            },
            "visibility": {
                "visible_ids": list(self.tol_visible_ids),
                "blocked": list(self.tol_blocked),
                "all_masked": self.tol_all_masked,
                "mask_reason": self.tol_mask_reason,
            },
            "recall": {
                "status_code": self.tol_recall_status,
                "trace": list(self.tol_recall_trace),
            },
            "ranking_rows": [r.serialize_tol_row() for r in self.tol_rows],
            "routed_ids": list(self.tol_routed_ids),
            "routed_tail_score": (round(self.tol_routed_tail_score, 6) if self.tol_routed_tail_score is not None else None),
            "telemetry_basis": self.tol_telemetry_basis,
            "privacy": {
                "minimized": True,
                "retained_query_fields": ["normalized_domain_terms"],
                "excluded_fields": ["raw_query_text", "driver_appeal_statement", "vehicle_plate", "contact_pii"],
            },
        }
        if include_digest:
            payload["evidence_digest"] = self.tol_evidence_digest
        return payload


@dataclass(frozen=True)
class AuditCandidateVerdict:
    """旧清单中单个候选的稽核结论。"""

    tol_lane_id: str
    tol_on_old_list: bool
    tol_claimed_rank: Optional[int]
    tol_claimed_score: Optional[float]
    tol_disposition: str
    tol_reason_code: str
    tol_stage: str
    tol_actual_rank: Optional[int]
    tol_routed_rank: Optional[int]
    tol_score: Optional[float]
    tol_score_gap: Optional[float]
    tol_rank_matches_claim: Optional[bool]
    tol_replay_score_delta: Optional[float]
    tol_detail: Dict[str, Any] = field(default_factory=dict)

    def serialize_tol_verdict(self) -> Dict[str, Any]:
        return {
            "lane_id": self.tol_lane_id,
            "on_old_list": self.tol_on_old_list,
            "claimed_rank": self.tol_claimed_rank,
            "claimed_score": (round(self.tol_claimed_score, 6) if self.tol_claimed_score is not None else None),
            "disposition": self.tol_disposition,
            "disposition_label": TOL_DISPOSITION_LABELS.get(self.tol_disposition, self.tol_disposition),
            "reason_code": self.tol_reason_code,
            "stage": self.tol_stage,
            "actual_rank": self.tol_actual_rank,
            "routed_rank": self.tol_routed_rank,
            "final_score": (round(self.tol_score, 6) if self.tol_score is not None else None),
            "score_gap": (round(self.tol_score_gap, 6) if self.tol_score_gap is not None else None),
            "rank_matches_claim": self.tol_rank_matches_claim,
            "replay_score_delta": (round(self.tol_replay_score_delta, 9) if self.tol_replay_score_delta is not None else None),
            "detail": dict(self.tol_detail),
        }


@dataclass(frozen=True)
class AuditCaseReport:
    """一次旧清单申诉稽核的完整案卷报告（最小化、可导出、可回读）。"""

    tol_case_id: str
    tol_receipt_id: str
    tol_generated_at: str
    tol_cutoff_at: str
    tol_receipt_verification: Dict[str, Any]
    tol_catalog_reproduction: Dict[str, Any]
    tol_evidence: Dict[str, Any]
    tol_reproduction: Dict[str, Any]
    tol_telemetry_basis: Dict[str, Any]
    tol_verdicts: Tuple[AuditCandidateVerdict, ...]
    tol_summary: Dict[str, Any]
    tol_privacy: Dict[str, Any]
    tol_case_digest: str = ""

    def serialize_tol_case(self, include_digest: bool = True) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "case_kind": "TOL_OLD_LIST_APPEAL_AUDIT_CASE",
            "case_id": self.tol_case_id,
            "receipt_id": self.tol_receipt_id,
            "generated_at": self.tol_generated_at,
            "cutoff_at": self.tol_cutoff_at,
            "receipt_verification": self.tol_receipt_verification,
            "catalog_reproduction": self.tol_catalog_reproduction,
            "ranking_evidence": self.tol_evidence,
            "reproduction": self.tol_reproduction,
            "telemetry_basis": self.tol_telemetry_basis,
            "verdicts": [v.serialize_tol_verdict() for v in self.tol_verdicts],
            "summary": dict(self.tol_summary),
            "privacy": dict(self.tol_privacy),
        }
        if include_digest:
            payload["case_digest"] = self.tol_case_digest
        return payload
