"""稽核证据最小化、PII 扫描与确定性摘要工具。

铁律：新留的排序证据只允许出现归一化货类/车道术语与目录/分值结构，
不得包含司机申诉原话，也不得夹带车牌、电话、证件等车货 PII。
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from typing import Any, Dict, Iterable, List, Sequence, Tuple

#: 中国大陆机动车号牌（含省份简称与新能源格式的宽松匹配）。
_TOL_PLATE_RE = re.compile(
    r"[京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼使领]"
    r"[A-Z][A-Z0-9]{4,6}"
)
#: 手机号（避免匹配更长数字串的片段）。
_TOL_PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
#: 18 位居民身份证号（末位可能为 X）。
_TOL_IDCARD_RE = re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")
#: 常见自由文本里的“车牌/电话/身份证”标签片段（保留标签本身无意义，命中即视为 PII 线索）。
_TOL_PII_PATTERNS: Tuple[re.Pattern[str], ...] = (_TOL_PLATE_RE, _TOL_PHONE_RE, _TOL_IDCARD_RE)


def tol_nfkc_lower(text: str) -> str:
    """NFKC 归一化并小写，与词典解析器的偏移投影口径保持一致。"""
    return unicodedata.normalize("NFKC", str(text)).lower().strip()


def tol_canonical_digest(payload: Any) -> str:
    """对任意 JSON 可序列化载荷计算稳定 sha256 摘要（取前 24 位，与回执摘要同口径）。"""
    body = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()[:24]


def tol_statement_digest(statement: str) -> str:
    """司机申诉原话的指纹：只存摘要，不存原文。"""
    norm = unicodedata.normalize("NFKC", str(statement or "")).strip()
    return "SHA256:" + hashlib.sha256(norm.encode("utf-8")).hexdigest()


def tol_pii_findings(text: str) -> List[str]:
    """返回文本中命中的车牌/电话/证件片段（去重、保序）。"""
    blob = str(text or "")
    found: List[str] = []
    seen = set()
    for pattern in _TOL_PII_PATTERNS:
        for match in pattern.findall(blob):
            token = match if isinstance(match, str) else match[0]
            if token not in seen:
                seen.add(token)
                found.append(token)
    return found


def tol_catalog_search_blob(lane_entry: Any) -> str:
    """与 entry_recall.lane_matcher 相同的目录可检索文本口径（不含分区字段）。"""
    passage = str(lane_entry.tol_meta.get("passage", "")) if getattr(lane_entry, "tol_meta", None) else ""
    return f"{lane_entry.appeal_title} {lane_entry.appeal_code} {' '.join(lane_entry.tol_tags)} {passage}".lower()


def tol_minimize_domain_terms(
    terms: Sequence[str],
    *,
    rule_vocab: Iterable[str] = (),
    catalog_blob: str = "",
) -> Tuple[str, ...]:
    """从查询扩展词中筛出对排序有业务意义的域术语。

    保留条件（满足其一，且自身不含 PII）：
    1. 与词典别名/规范词**归一化后完全相等**（受控业务词汇；查询中作为独立
       token 出现的规则词，如“活鱼水车申诉”）；
    2. 整体出现在绑定目录世代的可检索文本中（货类/车道/编码词）。

    注意不做“原始长句包含规则词即保留整句”的宽松匹配：司机自由叙述可能把
    车牌、姓名与业务词连成一个长 token（解析器命中规则后已另行追加规范词），
    此类长 token 对得分零贡献且属于无关车货信息，必须剔除。车牌、电话、
    证件等噪声词同样在此被丢弃。输出保持原查询顺序且去重。
    """
    vocab = {tol_nfkc_lower(v) for v in rule_vocab if str(v).strip()}
    blob = str(catalog_blob or "").lower()
    kept: List[str] = []
    seen = set()
    for raw in terms:
        term = str(raw or "").strip()
        if not term:
            continue
        norm = tol_nfkc_lower(term)
        if not norm or norm in seen:
            continue
        if tol_pii_findings(term):
            continue
        is_rule_vocab = norm in vocab
        is_catalog_vocab = bool(blob) and norm in blob
        if is_rule_vocab or is_catalog_vocab:
            seen.add(norm)
            kept.append(term)
    return tuple(kept)


def tol_scan_case_privacy(output_blob: str, appeal_statement: str = "") -> Dict[str, Any]:
    """扫描即将入案卷的序列化 JSON，确认不含申诉原话与 PII。"""
    blob = str(output_blob or "")
    statement = str(appeal_statement or "").strip()
    leak_findings: List[str] = []
    verbatim_scan_applied = False

    # 仅对有足够长度的完整申诉语句做“原话整句”比对；过短的词（如业务词
    # “水产”、单字标记）本就是允许保留的域术语，整串包含检查会误伤。
    if statement and len(statement) >= 8:
        verbatim_scan_applied = True
        if statement in blob:
            leak_findings.append("TOL_APPEAL_STATEMENT_VERBATIM_PRESENT")
        # 申诉原文中提取出的 PII 片段也不得出现在证据里。
        for pii in tol_pii_findings(statement):
            if pii in blob:
                leak_findings.append(f"TOL_PII_LEAK:{pii}")

    output_pii = tol_pii_findings(blob)
    if output_pii:
        leak_findings.append("TOL_OUTPUT_PII_PATTERN:" + ",".join(output_pii))

    return {
        "minimized": True,
        "status": "TOL_PRIVACY_CLEAN" if not leak_findings else "TOL_PRIVACY_LEAK_DETECTED",
        "appeal_statement_retained": False,
        "appeal_statement_digest": tol_statement_digest(statement) if statement else "",
        "verbatim_scan_applied": verbatim_scan_applied,
        "pii_pattern_hits_in_evidence": output_pii,
        "leak_findings": leak_findings,
        "retained_fields": ["normalized_domain_terms", "lane_ids", "ranks", "score_decomposition", "telemetry_cutoff_manifest"],
        "redacted_fields": ["raw_query_text", "driver_appeal_statement", "vehicle_plate", "driver_contact", "free_text_notes"],
    }


def tol_parse_old_list_payload(
    payload: Any,
    *,
    cli_lanes: Sequence[Dict[str, Any]] = (),
    cli_receipt_id: str = "",
    cli_case_id: str = "",
    appeal_text: str = "",
) -> Dict[str, Any]:
    """把多种旧清单输入形态归一化为服务层使用的请求字典。

    支持：裸 lane_id 列表、``{"entries|listed_entries|old_list": [...]}``、
    完整申诉包（含 ``receipt_id`` / ``appeal_text`` / ``case_id`` /
    ``query_context``），以及 CLI ``--lane`` 追加项。
    """
    data: Dict[str, Any] = {}
    if isinstance(payload, dict):
        data = dict(payload)
    elif isinstance(payload, (list, tuple)):
        data = {"entries": list(payload)}
    elif payload is None:
        data = {}
    else:
        raise ValueError("TOL_OLD_LIST_MUST_BE_OBJECT_OR_ARRAY")

    raw_entries = data.get("entries")
    if raw_entries is None:
        raw_entries = data.get("listed_entries", data.get("list", data.get("candidates")))
    nested_old_list = data.get("old_list")
    if raw_entries is None and isinstance(nested_old_list, dict):
        raw_entries = nested_old_list.get("entries", nested_old_list.get("listed_entries"))
    if raw_entries is None and isinstance(nested_old_list, list):
        raw_entries = nested_old_list

    entries: List[Dict[str, Any]] = []
    seen_lane = set()

    def _coerce_one(row: Any) -> Dict[str, Any] | None:
        if isinstance(row, str):
            lane_id = row.strip()
            return {"lane_id": lane_id} if lane_id else None
        if isinstance(row, dict):
            lane_id = str(row.get("lane_id", row.get("item_id", row.get("id", "")))).strip()
            if not lane_id:
                return None
            item: Dict[str, Any] = {"lane_id": lane_id}
            rank = row.get("claimed_rank", row.get("rank", row.get("list_rank")))
            if rank is not None and str(rank).strip() != "":
                try:
                    item["claimed_rank"] = int(rank)
                except (TypeError, ValueError):
                    item["claimed_rank"] = None
            score = row.get("claimed_score", row.get("score", row.get("final_score")))
            if score is not None and str(score).strip() != "":
                try:
                    item["claimed_score"] = float(score)
                except (TypeError, ValueError):
                    pass
            title = row.get("claimed_title", row.get("title", row.get("appeal_title")))
            if isinstance(title, str) and title.strip():
                item["claimed_title"] = title.strip()
            return item
        return None

    for row in raw_entries or []:
        coerced = _coerce_one(row)
        if coerced is None:
            continue
        key = coerced["lane_id"]
        if key in seen_lane:
            continue
        seen_lane.add(key)
        entries.append(coerced)

    for row in cli_lanes or []:
        coerced = _coerce_one(row) if not isinstance(row, str) else _coerce_one({"lane_id": row})
        if coerced is None:
            continue
        key = coerced["lane_id"]
        if key in seen_lane:
            # CLI 显式名次覆盖文件中的同名行。
            for existing in entries:
                if existing["lane_id"] == key:
                    if coerced.get("claimed_rank") is not None:
                        existing["claimed_rank"] = coerced["claimed_rank"]
                    if coerced.get("claimed_score") is not None:
                        existing["claimed_score"] = coerced["claimed_score"]
            continue
        seen_lane.add(key)
        entries.append(coerced)

    statement = appeal_text or str(data.get("appeal_text", data.get("appeal_statement", data.get("driver_statement", ""))) or "")
    context = data.get("query_context")
    if not isinstance(context, dict):
        context = data.get("query") if isinstance(data.get("query"), dict) else {}

    return {
        "case_id": str(cli_case_id or data.get("case_id", data.get("appeal_id", data.get("list_id", ""))) or ""),
        "receipt_id": str(cli_receipt_id or data.get("receipt_id", data.get("receipt", "")) or "").strip(),
        "entries": entries,
        "appeal_statement": statement,
        "query_context": dict(context or {}),
        "source_label": str(data.get("source_label", "old_list")),
    }
