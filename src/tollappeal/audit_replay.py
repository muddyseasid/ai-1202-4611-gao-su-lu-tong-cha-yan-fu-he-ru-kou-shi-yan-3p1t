"""M8 稽核回放门面模块。

多数实现以子包 ``tollappeal.audit_case`` 承载契约、纯回放与服务；
本模块提供按“audit_replay / reconstruct evidence”语义的稳定导入别名，
便于稽核工具链与外部测试按模块名直接引用。
"""

from __future__ import annotations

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

#: 按“回放服务”命名的别名。
AppealLaneAuditReplayService = AppealLaneAuditCaseService
#: 按“证据重建服务”命名的别名。
AppealLaneRankingEvidenceService = AppealLaneAuditCaseService

__all__ = [
    "AppealLaneAuditCaseService",
    "AppealLaneAuditReplayService",
    "AppealLaneRankingEvidenceService",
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
