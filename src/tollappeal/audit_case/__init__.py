"""M8 稽核旧清单回放与最小化排序证据子包。"""

from tollappeal.audit_case.contracts import (
    TOL_DISPOSITION_INCLUDED,
    TOL_DISPOSITION_NOT_IN_CATALOG,
    TOL_DISPOSITION_POLICY_BLOCKED,
    TOL_DISPOSITION_RANKED_OUT,
    TOL_DISPOSITION_RECALL_MISSED,
    AuditCandidateVerdict,
    AuditCaseReport,
    AuditOldList,
    AuditOldListEntry,
    AuditRankRow,
    RankingEvidence,
)
from tollappeal.audit_case.redaction import (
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
from tollappeal.audit_case.service import (
    AppealLaneAuditCaseError,
    AppealLaneAuditCaseService,
    AppealLaneAuditInvalidOldListError,
    AppealLaneAuditPrivacyError,
    AppealLaneAuditReceiptNotFoundError,
)

# 兼容性别名：部分调用方可能按“回放/重建”语义引用 AuditReplayService。
AppealLaneAuditReplayService = AppealLaneAuditCaseService

__all__ = [
    "AppealLaneAuditCaseService",
    "AppealLaneAuditReplayService",
    "AppealLaneAuditCaseError",
    "AppealLaneAuditReceiptNotFoundError",
    "AppealLaneAuditInvalidOldListError",
    "AppealLaneAuditPrivacyError",
    "AuditCaseReport",
    "AuditCandidateVerdict",
    "AuditOldList",
    "AuditOldListEntry",
    "AuditRankRow",
    "RankingEvidence",
    "TOL_DISPOSITION_INCLUDED",
    "TOL_DISPOSITION_RANKED_OUT",
    "TOL_DISPOSITION_RECALL_MISSED",
    "TOL_DISPOSITION_POLICY_BLOCKED",
    "TOL_DISPOSITION_NOT_IN_CATALOG",
    "tol_build_telemetry_basis",
    "tol_compute_rank_basis",
    "tol_run_point_in_time_recall",
    "tol_minimize_domain_terms",
    "tol_parse_old_list_payload",
    "tol_scan_case_privacy",
    "tol_statement_digest",
]
