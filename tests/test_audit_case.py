"""M8 稽核旧清单回放与最小化排序证据测试。

覆盖任务的六条验收主线（TRAP-55 ~ TRAP-60）：
- TRAP-55 以既有回执摘要/编号验真，旧回执在目录改版后仍可稽核；
- TRAP-56 区分漏召回（recall_missed）与排序落选（ranked_out）及拦截/缺目；
- TRAP-57 案卷只保留归一化域术语与分值分解，不含查询全文/司机申诉原话/PII；
- TRAP-58 绑定 catalog 世代快照回放，改版后原名次与分差零漂移可复现；
- TRAP-59 晚于查询时刻到达的耗时读数按 arrived_at 截止排除；
- TRAP-60 新留排序证据经隐私扫描闸门且可持久化回读、CLI/HTTP 双形态可用。
"""

from __future__ import annotations

import io
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Dict, Tuple

from tollappeal.cli import run_tol_cli
from tollappeal.db_store import TollAuditLedger
from tollappeal.http_app import create_tol_http_server
from tollappeal.pipeline import AppealRouterPipeline
from tollappeal.seed_loader import load_tol_baseline_seed
from tollappeal.audit_case.service import (
    AppealLaneAuditCaseService,
    AppealLaneAuditReceiptNotFoundError,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
AUDIT_FIXTURE = REPO_ROOT / "sample_data" / "audit_old_list.json"

APPEAL_STATEMENT = (
    "司机申诉原话标记句：我是司机李雷，车牌沪BD12345，联系电话13800138000，"
    "身份证11010119900307123X，12月2日上午拉活鱼走华东主线，"
    "旧清单上没有 TOL-1105，要求稽核当时为何落选，请保留核查结论但不要把这段话放进案卷。"
)
SECRET_FRAGMENTS = ["司机申诉原话标记句", "李雷", "沪BD12345", "13800138000", "11010119900307123X"]


class TestAppealLaneAuditCaseBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "tollappeal_audit.sqlite3"
        self.store = TollAuditLedger(self.db_path)
        load_tol_baseline_seed(self.store.connection)
        self.pipe = AppealRouterPipeline(self.store)
        self.audit_svc = AppealLaneAuditCaseService(self.store.connection)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def _canonical_query(self, **overrides: Any) -> Dict[str, Any]:
        params: Dict[str, Any] = {
            "query_text": "活鱼水车申诉 水产",
            "at": "2026-12-02T10:00:00Z",
            "zone": "华东主线",
            "limit": 5,
            "subject_id": "driver-8821",
        }
        params.update(overrides)
        return self.pipe.execute_tol_query(**params)

    def _verdict_map(self, case: Dict[str, Any], on_list_only: bool = False) -> Dict[str, Dict[str, Any]]:
        return {
            v["lane_id"]: v
            for v in case["verdicts"]
            if (not on_list_only or v["on_old_list"])
        }

    def _assert_no_secrets(self, blob: str) -> None:
        for secret in SECRET_FRAGMENTS:
            self.assertNotIn(secret, blob, f"案卷泄漏敏感片段: {secret}")


class TestRankingEvidenceCapture(TestAppealLaneAuditCaseBase):
    def test_query_captures_minimized_evidence_with_rank_gaps(self) -> None:
        """TRAP-57/58: 查询链路自动冻结最小化排序证据，含原名次与分差。"""
        q = self._canonical_query()
        rid = q["receipt"]["receipt_id"]
        evidence = q["ranking_evidence"]

        self.assertEqual(evidence["receipt_id"], rid)
        # 只保留受控域术语，绝不保留原始查询文本字段值。
        self.assertEqual(
            evidence["query_terms"],
            ["鲜活水产绿通查验复核", "活鱼水车申诉", "水产"],
        )
        self.assertIsNone(evidence["query_text"])
        self.assertIsNone(evidence["appeal_statement"])
        ev_blob = json.dumps(evidence, ensure_ascii=False)
        self.assertNotIn("活鱼水车申诉 水产", ev_blob.replace('["鲜活水产绿通查验复核", "活鱼水车申诉", "水产"]', ""))

        self.assertEqual(evidence["routed_ids"], ["TOL-1102", "TOL-1101"])
        rows = {r["lane_id"]: r for r in evidence["ranking_rows"]}
        self.assertEqual(rows["TOL-1102"]["routed_rank"], 1)
        self.assertAlmostEqual(rows["TOL-1102"]["final_score"], 1.982656, places=5)
        self.assertEqual(rows["TOL-1101"]["routed_rank"], 2)
        self.assertAlmostEqual(rows["TOL-1101"]["final_score"], 1.893607, places=5)
        self.assertAlmostEqual(rows["TOL-1101"]["score_gaps"]["to_leader"], 0.089049, places=5)
        self.assertTrue(evidence["evidence_digest"])

        # 持久化后可按回执回读。
        reloaded = self.audit_svc.load_ranking_evidence(rid)
        self.assertIsNotNone(reloaded)
        self.assertEqual(reloaded["evidence_digest"], evidence["evidence_digest"])
        counts = self.store.fetch_tol_counts()
        self.assertGreaterEqual(counts["rank_evidence"], 1)

    def test_pii_laden_query_terms_are_minimized_and_replay_stable(self) -> None:
        """TRAP-57: 查询文本夹带车牌/电话时，冻结证据只留域术语且回放分差不变。"""
        q = self._canonical_query(
            query_text="车牌沪BD12345 电话13800138000 活鱼水车申诉 水产",
            subject_id="driver-pii",
        )
        rid = q["receipt"]["receipt_id"]
        ev_blob = json.dumps(q["ranking_evidence"], ensure_ascii=False)
        self.assertNotIn("沪BD12345", ev_blob)
        self.assertNotIn("13800138000", ev_blob)
        self.assertEqual(q["ranking_evidence"]["query_terms"], ["鲜活水产绿通查验复核", "活鱼水车申诉", "水产"])

        case = self.pipe.reconstruct_tol_audit_case(
            receipt_id=rid,
            old_list={"entries": [{"lane_id": "TOL-1102", "claimed_rank": 1}, {"lane_id": "TOL-1101", "claimed_rank": 2}]},
            appeal_text=APPEAL_STATEMENT,
            case_id="CASE-PII-QUERY",
        )
        self.assertTrue(case["reproduction"]["consistent"], case["reproduction"])
        self.assertEqual(case["privacy"]["status"], "TOL_PRIVACY_CLEAN")
        self._assert_no_secrets(json.dumps(case, ensure_ascii=False))

    def test_narrative_long_token_containing_alias_is_not_retained(self) -> None:
        """TRAP-57 加固：司机叙述把姓名/车牌/电话与业务别名连成一个长 token 时，
        证据只保留规范域词，长句与 PII 不得进入排序证据，且回放仍一致。"""
        narrative_query = "司机李雷沪BD12345电话13800138000活鱼水车申诉水产"
        q = self._canonical_query(query_text=narrative_query, subject_id="driver-narrative")
        rid = q["receipt"]["receipt_id"]
        evidence = q["ranking_evidence"]
        ev_blob = json.dumps(evidence, ensure_ascii=False)
        for leak in ("李雷", "沪BD12345", "沪bd12345", "13800138000", "司机"):
            self.assertNotIn(leak, ev_blob, f"排序证据泄漏叙述片段: {leak}")
        # 规范货类词仍在，且两个华东水产入口照常入榜。
        self.assertIn("鲜活水产绿通查验复核", evidence["query_terms"])
        self.assertEqual(evidence["routed_ids"], ["TOL-1102", "TOL-1101"])

        case = self.pipe.reconstruct_tol_audit_case(
            receipt_id=rid,
            old_list={"entries": [{"lane_id": "TOL-1102", "claimed_rank": 1}, {"lane_id": "TOL-1101", "claimed_rank": 2}]},
            case_id="CASE-NARR-QUERY",
        )
        self.assertTrue(case["reproduction"]["consistent"], case["reproduction"])
        case_blob = json.dumps(case, ensure_ascii=False)
        for leak in ("李雷", "沪BD12345", "13800138000"):
            self.assertNotIn(leak, case_blob)


class TestOldListVerdictClassification(TestAppealLaneAuditCaseBase):
    def test_classify_included_recall_miss_and_policy_blocked(self) -> None:
        """TRAP-56: 一张旧清单同时覆盖入榜、分区漏召回、政策拦截三类去向。"""
        q = self._canonical_query()
        rid = q["receipt"]["receipt_id"]
        old_list = {
            "case_id": "CASE-CLASSIFY-1",
            "appeal_text": APPEAL_STATEMENT,
            "query_context": {"zone": "华东主线", "subject_id": "driver-8821", "limit": 5},
            "entries": [
                {"lane_id": "TOL-1102", "claimed_rank": 1},
                {"lane_id": "TOL-1101", "claimed_rank": 2},
                {"lane_id": "TOL-1103", "claimed_rank": 3},
                {"lane_id": "TOL-1105", "claimed_rank": 4},
                {"lane_id": "TOL-1104", "claimed_rank": 5},
            ],
        }
        case = self.pipe.reconstruct_tol_audit_case(receipt_id=rid, old_list=old_list)
        self.assertEqual(case["case_id"], "CASE-CLASSIFY-1")
        v = self._verdict_map(case, on_list_only=True)

        # 验真：摘要与回执编号重算一致；此时世代未漂移。
        ver = case["receipt_verification"]
        self.assertTrue(ver["found"])
        self.assertTrue(ver["authentic"])
        self.assertTrue(ver["digest_match"])
        self.assertTrue(ver["receipt_id_match"])
        self.assertEqual(ver["edition_drift_slots"], [])

        self.assertEqual(v["TOL-1102"]["disposition"], "included")
        self.assertEqual(v["TOL-1102"]["reason_code"], "TOL_LISTED_IN_RECEIPT")
        self.assertEqual(v["TOL-1102"]["actual_rank"], 1)
        self.assertTrue(v["TOL-1102"]["rank_matches_claim"])
        self.assertAlmostEqual(v["TOL-1102"]["final_score"], 1.982656, places=5)

        self.assertEqual(v["TOL-1101"]["disposition"], "included")
        self.assertEqual(v["TOL-1101"]["actual_rank"], 2)
        self.assertTrue(v["TOL-1101"]["rank_matches_claim"])
        self.assertAlmostEqual(v["TOL-1101"]["score_gap"], 0.089049, places=5)

        # TOL-1103（华中）/ TOL-1105（西南）被华东分区池排除 => 漏召回。
        for lane_id in ("TOL-1103", "TOL-1105"):
            self.assertEqual(v[lane_id]["disposition"], "recall_missed", lane_id)
            self.assertEqual(v[lane_id]["reason_code"], "TOL_RECALL_ZONE_POOL_EXCLUDED", lane_id)
            self.assertTrue(v[lane_id]["detail"]["zone_pool_excluded"])
            self.assertIsNone(v[lane_id]["final_score"])

        # TOL-1104 被禁售窗口规则拦截，根本不进入召回。
        self.assertEqual(v["TOL-1104"]["disposition"], "policy_blocked")
        self.assertEqual(v["TOL-1104"]["reason_code"], "LEGACY_PAPER_LANE_FROZEN")

        counts = case["summary"]["old_list_disposition_counts"]
        self.assertEqual(counts["included"], 2)
        self.assertEqual(counts["recall_missed"], 2)
        self.assertEqual(counts["policy_blocked"], 1)
        self.assertTrue(case["reproduction"]["consistent"])
        self.assertEqual(case["reproduction"]["max_score_abs_delta"], 0.0)

        # 隐私：案卷 JSON、数据库案卷表与旧清单表均不含申诉原话/PII。
        report_blob = json.dumps(case, ensure_ascii=False)
        self._assert_no_secrets(report_blob)
        self.assertEqual(case["privacy"]["status"], "TOL_PRIVACY_CLEAN")
        self.assertTrue(case["privacy"]["appeal_statement_digest"].startswith("SHA256:"))
        db_row = self.store.connection.execute(
            "SELECT tol_report_json, tol_old_list_json FROM tol_audit_cases WHERE tol_case_id=?",
            ("CASE-CLASSIFY-1",),
        ).fetchone()
        self.assertIsNotNone(db_row)
        self._assert_no_secrets(db_row[0])
        self._assert_no_secrets(db_row[1])
        reloaded = self.pipe.read_tol_audit_case("CASE-CLASSIFY-1")
        self.assertEqual(len(reloaded["verdicts"]), len(case["verdicts"]))

    def test_rank_loss_with_limit_is_distinct_from_recall_miss(self) -> None:
        """TRAP-56 核心：limit=1 时 TOL-1101 已召回但排序截断落选，TOL-1105 仍为漏召回。"""
        q = self._canonical_query(limit=1)
        rid = q["receipt"]["receipt_id"]
        self.assertEqual(q["receipt"]["item_ids"], ["TOL-1102"])

        case = self.pipe.reconstruct_tol_audit_case(
            receipt_id=rid,
            old_list={"entries": [
                {"lane_id": "TOL-1102", "claimed_rank": 1},
                {"lane_id": "TOL-1101", "claimed_rank": 2},
                {"lane_id": "TOL-1105", "claimed_rank": 3},
            ]},
            case_id="CASE-CUTOFF-1",
        )
        v = self._verdict_map(case, on_list_only=True)
        self.assertEqual(v["TOL-1102"]["disposition"], "included")
        self.assertEqual(v["TOL-1102"]["actual_rank"], 1)

        self.assertEqual(v["TOL-1101"]["disposition"], "ranked_out")
        self.assertEqual(v["TOL-1101"]["reason_code"], "TOL_RANK_CUTOFF_BY_LIMIT")
        self.assertEqual(v["TOL-1101"]["stage"], "final_ranking")
        # 有完整分值分解与召回名次，证明它进过双路召回。
        self.assertIsNotNone(v["TOL-1101"]["detail"]["recall_rank"])
        self.assertGreater(v["TOL-1101"]["detail"]["recall_rank"], 0)
        self.assertAlmostEqual(v["TOL-1101"]["final_score"], 1.893607, places=5)
        self.assertAlmostEqual(v["TOL-1101"]["score_gap"], 0.089049, places=5)
        self.assertIn("排序落选", v["TOL-1101"]["disposition_label"])

        self.assertEqual(v["TOL-1105"]["disposition"], "recall_missed")
        self.assertEqual(v["TOL-1105"]["reason_code"], "TOL_RECALL_ZONE_POOL_EXCLUDED")
        self.assertTrue(case["reproduction"]["consistent"])

    def test_unknown_and_later_added_lane_classification(self) -> None:
        """TRAP-58: 旧清单中的陌生编号与改版后新增入口给出缺目类别。"""
        q = self._canonical_query()
        rid = q["receipt"]["receipt_id"]
        # 先做一次目录改版发布 gen2（新增 TOL-1106）。
        self.pipe.stage_tol_catalog_batch(
            "revamp-classify",
            [
                {
                    "item_id": "TOL-1106",
                    "title": "鲜活水产绿通查验复核 改版新增语音入口",
                    "zone": "华东主线",
                    "code": "GRN-AQUA-D",
                    "tags": ["鲜活水产绿通查验复核", "语音", "对照组", "水产"],
                    "base_metric": 160.0,
                    "base_score": 0.97,
                    "exposure_pos": 2,
                    "is_new": True,
                    "arm": "control",
                    "window_start": "2026-01-01T00:00:00Z",
                    "window_end": "2027-06-01T00:00:00Z",
                }
            ],
            "2026-12-02T11:00:00Z",
        )
        self.pipe.publish_tol_catalog_batch("revamp-classify", 1, "2026-12-02T11:05:00Z")

        case = self.pipe.reconstruct_tol_audit_case(
            receipt_id=rid,
            old_list={"entries": [{"lane_id": "TOL-1106"}, {"lane_id": "TOL-9999"}]},
            case_id="CASE-ABSENT-1",
        )
        v = self._verdict_map(case, on_list_only=True)
        self.assertEqual(v["TOL-1106"]["disposition"], "not_in_catalog")
        self.assertEqual(v["TOL-1106"]["reason_code"], "TOL_LANE_ADDED_AFTER_RECEIPT_EDITION")
        self.assertTrue(v["TOL-1106"]["detail"]["present_in_live_catalog"])
        self.assertEqual(v["TOL-9999"]["disposition"], "not_in_catalog")
        self.assertEqual(v["TOL-9999"]["reason_code"], "TOL_LANE_ABSENT_AT_BOUND_CATALOG")
        self.assertFalse(v["TOL-9999"]["detail"]["present_in_live_catalog"])


class TestReproducibilityAfterRevamp(TestAppealLaneAuditCaseBase):
    def test_original_ranks_and_gaps_reproducible_after_catalog_revamp(self) -> None:
        """TRAP-58: 目录改版（改名+改分+新增）后，旧回执原名次与分差仍按 gen1 快照复现。"""
        q = self._canonical_query()
        rid = q["receipt"]["receipt_id"]
        original_1102_title = q["ranking_evidence"]["ranking_rows"][0]["title"]
        self.assertEqual(original_1102_title, "鲜活水产绿通查验复核 视频连线复核入口")

        revamp_rows = [
            {
                "item_id": "TOL-1102",
                "title": "鲜活水产绿通查验复核 视频连线复核入口（改版改名）",
                "zone": "华东主线",
                "code": "GRN-AQUA-B",
                "tags": ["鲜活水产绿通查验复核", "实验组", "视频", "水产"],
                "base_metric": 210.0,
                "base_score": 0.99,
                "exposure_pos": 2,
                "is_new": True,
                "arm": "treatment",
                "window_start": "2026-01-01T00:00:00Z",
                "window_end": "2027-06-01T00:00:00Z",
            },
            {
                "item_id": "TOL-1106",
                "title": "鲜活水产绿通查验复核 改版后新增语音入口",
                "zone": "华东主线",
                "code": "GRN-AQUA-D",
                "tags": ["鲜活水产绿通查验复核", "语音", "对照组", "水产"],
                "base_metric": 160.0,
                "base_score": 0.97,
                "exposure_pos": 2,
                "is_new": True,
                "arm": "control",
                "window_start": "2026-01-01T00:00:00Z",
                "window_end": "2027-06-01T00:00:00Z",
            },
        ]
        self.pipe.stage_tol_catalog_batch("revamp-full", revamp_rows, "2026-12-02T11:00:00Z")
        pub = self.pipe.publish_tol_catalog_batch("revamp-full", 1, "2026-12-02T11:05:00Z")
        self.assertEqual(pub["generation"], 2)

        export_path = Path(self._tmp.name) / "case_revamp.json"
        case = self.pipe.reconstruct_tol_audit_case(
            receipt_id=rid,
            old_list={
                "case_id": "CASE-REVAMP-1",
                "appeal_text": APPEAL_STATEMENT,
                "entries": [
                    {"lane_id": "TOL-1102", "claimed_rank": 1},
                    {"lane_id": "TOL-1101", "claimed_rank": 2},
                    {"lane_id": "TOL-1106", "claimed_rank": 9},
                ],
            },
            export_path=export_path,
        )

        # 验真通过，但在线世代已漂移（catalog 位）——旧回执不能用当前目录直接解释。
        ver = case["receipt_verification"]
        self.assertTrue(ver["authentic"])
        self.assertFalse(ver["edition_check_valid"])
        self.assertEqual(ver["edition_drift_slots"], ["catalog"])
        self.assertEqual(ver["bound_editions"]["catalog"], 1)
        self.assertEqual(ver["live_editions"]["catalog"], 2)

        cat_repro = case["catalog_reproduction"]
        self.assertTrue(cat_repro["catalog_revamped"])
        self.assertEqual(cat_repro["bound_catalog_generation"], 1)
        self.assertTrue(cat_repro["snapshot_available"])
        self.assertIn("TOL-1106", cat_repro["lanes_added_after_edition"])

        # 回放严格复现原名次与分差。
        repro = case["reproduction"]
        self.assertTrue(repro["consistent"], repro)
        self.assertEqual(repro["replayed_routed_ids"], ["TOL-1102", "TOL-1101"])
        self.assertEqual(repro["max_score_abs_delta"], 0.0)

        v = self._verdict_map(case, on_list_only=True)
        self.assertEqual(v["TOL-1102"]["actual_rank"], 1)
        self.assertAlmostEqual(v["TOL-1102"]["final_score"], 1.982656, places=5)
        self.assertEqual(v["TOL-1101"]["actual_rank"], 2)
        self.assertAlmostEqual(v["TOL-1101"]["score_gap"], 0.089049, places=5)
        self.assertEqual(v["TOL-1106"]["disposition"], "not_in_catalog")

        # 冻结证据行仍指向 gen1 旧标题/旧分值，未被改版污染。
        frozen_rows = {r["lane_id"]: r for r in case["ranking_evidence"]["ranking_rows"]}
        self.assertEqual(frozen_rows["TOL-1102"]["title"], original_1102_title)
        self.assertNotIn("改版改名", json.dumps(case["ranking_evidence"], ensure_ascii=False))
        self.assertAlmostEqual(frozen_rows["TOL-1102"]["final_score"], 1.982656, places=5)
        # 当前在线目录确实已是改版后分值。
        live_1102 = next(it for it in self.pipe.list_tol_catalog_items() if it["lane_id"] == "TOL-1102")
        self.assertAlmostEqual(live_1102["tol_base_score"], 0.99, places=6)

        # 原子导出的案卷与返回一致且不含申诉秘密。
        self.assertTrue(export_path.is_file())
        exported = json.loads(export_path.read_text(encoding="utf-8"))
        self.assertEqual(exported["case_id"], "CASE-REVAMP-1")
        self._assert_no_secrets(export_path.read_text(encoding="utf-8"))


class TestTelemetryCutoff(TestAppealLaneAuditCaseBase):
    def test_late_arriving_latency_readings_excluded_from_audit_basis(self) -> None:
        """TRAP-59: 种子内置 17:00 采样/17:02 到达的 980ms 读数不得进入 10:00 稽核依据。"""
        q = self._canonical_query()
        rid = q["receipt"]["receipt_id"]
        case = self.pipe.reconstruct_tol_audit_case(
            receipt_id=rid, old_list={"entries": [{"lane_id": "TOL-1102"}, {"lane_id": "TOL-1101"}]},
            case_id="CASE-TEL-1",
        )
        basis = case["telemetry_basis"]
        self.assertTrue(basis["late_arrival_readings_excluded"])
        excluded = {(e["lane_id"], e["raw_value"]): e for e in basis["excluded_readings"]}
        self.assertIn(("TOL-1102", 980.0), excluded)
        self.assertEqual(excluded[("TOL-1102", 980.0)]["reason_code"], "TOL_TELEMETRY_ARRIVED_AFTER_CUTOFF")
        self.assertGreater(excluded[("TOL-1102", 980.0)]["ingested_at"], basis["cutoff_at"])

        # TOL-1102 当时采用 0.205 sec 换算的 205ms（v1），而不是 980ms；护栏未越界。
        signals = basis["signals"]
        self.assertAlmostEqual(signals["TOL-1102"]["canonical_value"], 205.0, places=4)
        self.assertEqual(signals["TOL-1102"]["schema_ver"], "v1")
        self.assertAlmostEqual(signals["TOL-1101"]["canonical_value"], 175.0, places=4)
        self.assertFalse(basis["guardrail"]["breached"])
        self.assertLess(basis["guardrail"]["failure_rate"], 0.05)

        # 稽核之后又到达一条未来读数，再次回放同一回执仍按 10:00 截止排除。
        self.pipe.ingest_tol_telemetry(
            {
                "item_id": "TOL-1101",
                "value": 9999.0,
                "unit": "ms",
                "schema_ver": "v2",
                "sampled_at": "2026-12-02T22:30:00Z",
                "ingested_at": "2026-12-02T22:35:00Z",
                "arm": "control",
                "exposures": 10,
                "failures": 0,
            },
            "2026-12-02T22:00:00Z",
        )
        case2 = self.pipe.reconstruct_tol_audit_case(
            receipt_id=rid, old_list={"entries": [{"lane_id": "TOL-1101"}]}, case_id="CASE-TEL-2"
        )
        basis2 = case2["telemetry_basis"]
        self.assertAlmostEqual(basis2["signals"]["TOL-1101"]["canonical_value"], 175.0, places=4)
        late_values = [(e["lane_id"], e["raw_value"]) for e in basis2["excluded_readings"]]
        self.assertIn(("TOL-1101", 9999.0), late_values)
        self.assertIn(("TOL-1102", 980.0), late_values)
        self.assertTrue(case2["reproduction"]["consistent"])

        # 对照：把截止点放到 20:00，17:02 到达的坏读数应当进入并触发护栏（证明是截止而非删数）。
        items = self.pipe.tol_catalog.list_tol_items()
        late_bundle = self.pipe.tol_telemetry.resolve_tol_bundle(items, "2026-12-02T20:00:00Z")
        self.assertTrue(late_bundle.tol_guardrail.tol_breached)
        self.assertAlmostEqual(late_bundle.tol_signals["TOL-1102"].tol_canon_val, 980.0, places=3)


class TestLegacyReceiptAndErrors(TestAppealLaneAuditCaseBase):
    def test_legacy_receipt_without_frozen_evidence_uses_receipt_anchor(self) -> None:
        """旧回执（升级前签发、无证据行）仍可稽核：回执名次为权威锚点，上下文可回放。"""
        lex = self.pipe.tol_lexicon
        cat = self.pipe.tol_catalog
        rest = self.pipe.tol_restriction
        rec = self.pipe.tol_recall
        tel = self.pipe.tol_telemetry
        ranker = self.pipe.tol_ranker
        audit = self.pipe.tol_audit
        at = "2026-12-02T10:00:00Z"
        items = cat.list_tol_items()
        parsed = lex.parse_tol_request("活鱼水车申诉 水产", at)
        vis = rest.evaluate_tol_items(items, at, None)
        recall = rec.retrieve_tol_candidates(parsed, items, vis, "华东主线")
        bundle = tel.resolve_tol_bundle(items, at)
        plan = ranker.rank_tol_candidates(recall, items, bundle, 5, "driver-8821", "", at)
        slip = audit.issue_tol_receipt(parsed, vis, plan, cat.current_tol_cat_gen(), bundle.tol_tel_gen, at)
        self.assertIsNone(self.audit_svc.load_ranking_evidence(slip.tol_receipt_id))

        case = self.pipe.reconstruct_tol_audit_case(
            receipt_id=slip.tol_receipt_id,
            old_list={
                "query_context": {"zone": "华东主线", "subject_id": "driver-8821", "limit": 5},
                "entries": [{"lane_id": "TOL-1102", "claimed_rank": 1}, {"lane_id": "TOL-1101", "claimed_rank": 2}],
            },
            case_id="CASE-LEGACY-1",
        )
        self.assertTrue(case["receipt_verification"]["authentic"])
        self.assertTrue(case["reproduction"]["consistent"], case["reproduction"])
        v = self._verdict_map(case, on_list_only=True)
        self.assertEqual(v["TOL-1102"]["disposition"], "included")
        self.assertEqual(v["TOL-1102"]["actual_rank"], 1)
        self.assertEqual(v["TOL-1101"]["disposition"], "included")
        self.assertEqual(v["TOL-1101"]["actual_rank"], 2)

        # 不传上下文时，回执锚点仍保证两个入榜候选名次正确（最佳努力回放只影响落选解释）。
        case2 = self.pipe.reconstruct_tol_audit_case(
            receipt_id=slip.tol_receipt_id,
            entries=[{"lane_id": "TOL-1102", "claimed_rank": 1}, {"lane_id": "TOL-1101", "claimed_rank": 2}],
            case_id="CASE-LEGACY-2",
        )
        v2 = self._verdict_map(case2, on_list_only=True)
        self.assertEqual(v2["TOL-1102"]["actual_rank"], 1)
        self.assertEqual(v2["TOL-1101"]["actual_rank"], 2)
        self.assertEqual(v2["TOL-1102"]["disposition"], "included")
        self.assertEqual(v2["TOL-1101"]["disposition"], "included")

    def test_missing_receipt_raises_not_found(self) -> None:
        with self.assertRaises(AppealLaneAuditReceiptNotFoundError):
            self.audit_svc.reconstruct_case(receipt_id="GRD-DOES-NOT-EXIST")

    def test_missing_receipt_id_rejected(self) -> None:
        from tollappeal.audit_case.service import AppealLaneAuditInvalidOldListError

        with self.assertRaises(AppealLaneAuditInvalidOldListError):
            self.audit_svc.reconstruct_case(old_list={"entries": [{"lane_id": "TOL-1101"}]})


class TestAuditCliAndHttp(TestAppealLaneAuditCaseBase):
    def test_cli_audit_case_with_fixture_and_lane_mode(self) -> None:
        q = self._canonical_query()
        rid = q["receipt"]["receipt_id"]

        list_file = Path(self._tmp.name) / "old_list.json"
        fixture = json.loads(AUDIT_FIXTURE.read_text(encoding="utf-8"))
        fixture["receipt_id"] = rid
        fixture["case_id"] = "CLI-FIXTURE-CASE"
        list_file.write_text(json.dumps(fixture, ensure_ascii=False), encoding="utf-8")
        export_file = Path(self._tmp.name) / "cli_case.json"

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = run_tol_cli(
                ["--db", str(self.db_path), "audit-case", "--receipt-id", rid,
                 "--list-file", str(list_file), "--export", str(export_file)]
            )
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["case_id"], "CLI-FIXTURE-CASE")
        self.assertTrue(out["receipt_verification"]["authentic"])
        self.assertTrue(out["reproduction"]["consistent"])
        verdicts = {v["lane_id"]: v for v in out["verdicts"] if v["on_old_list"]}
        self.assertEqual(verdicts["TOL-1102"]["disposition"], "included")
        self.assertEqual(verdicts["TOL-1101"]["disposition"], "included")
        self.assertEqual(verdicts["TOL-1105"]["disposition"], "recall_missed")
        self.assertTrue(export_file.is_file())
        # 样例申诉包中的司机原话与车货 PII 同样不得进入终端输出或导出案卷。
        fixture_blob = AUDIT_FIXTURE.read_text(encoding="utf-8")
        for secret in ("王建国", "沪BD12345", "13800138000", "稽核同志您好"):
            self.assertIn(secret, fixture_blob, "样例夹具应包含用于脱敏验证的申诉原话")
            self.assertNotIn(secret, buf.getvalue(), f"CLI 输出泄漏: {secret}")
            self.assertNotIn(secret, export_file.read_text(encoding="utf-8"), f"导出案卷泄漏: {secret}")

        # --lane 追加模式与别名命令。
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = run_tol_cli(
                ["--db", str(self.db_path), "audit-appeal", "--receipt-id", rid,
                 "--lane", "TOL-1104:5", "--case-id", "CLI-LANE-CASE",
                 "--appeal-text", "CLI 申诉原话秘密句子ZZZ 沪BD12345"]
            )
        self.assertEqual(rc2, 0)
        out2 = json.loads(buf2.getvalue())
        lane_verdicts = {v["lane_id"]: v for v in out2["verdicts"] if v["on_old_list"]}
        self.assertEqual(lane_verdicts["TOL-1104"]["disposition"], "policy_blocked")
        self.assertNotIn("秘密句子ZZZ", buf2.getvalue())
        self.assertNotIn("沪BD12345", buf2.getvalue())

        # 不存在的回执 -> 退出码 2 与错误 JSON。
        buf3 = io.StringIO()
        with redirect_stdout(buf3):
            rc3 = run_tol_cli(["--db", str(self.db_path), "audit-case", "--receipt-id", "GRD-NOPE", "--lane", "TOL-1101"])
        self.assertEqual(rc3, 2)
        err = json.loads(buf3.getvalue())
        self.assertIn("TOL_RECEIPT_NOT_FOUND", err["error"])

    def test_http_audit_endpoints(self) -> None:
        server = create_tol_http_server("127.0.0.1", 0, self.pipe)
        port = int(server.server_address[1])
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            def http(method: str, path: str, body: Dict[str, Any] | None = None) -> Tuple[int, Dict[str, Any]]:
                data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}{path}",
                    data=data,
                    headers={"Content-Type": "application/json"},
                    method=method,
                )
                try:
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        return int(resp.status), json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as exc:
                    return int(exc.code), json.loads(exc.read().decode("utf-8"))

            q = self._canonical_query()
            rid = q["receipt"]["receipt_id"]

            st, ev = http("GET", f"/api/v1/receipts/{rid}/ranking-evidence")
            self.assertEqual(st, 200)
            self.assertEqual(ev["ranking_evidence"]["receipt_id"], rid)

            st, case = http(
                "POST", "/api/v1/audit-cases",
                {"receipt_id": rid, "case_id": "HTTP-CASE-1", "appeal_text": APPEAL_STATEMENT,
                 "entries": [{"lane_id": "TOL-1102", "claimed_rank": 1}, {"lane_id": "TOL-1101", "claimed_rank": 2}]},
            )
            self.assertEqual(st, 200, case)
            self.assertEqual(case["case_id"], "HTTP-CASE-1")
            self.assertTrue(case["reproduction"]["consistent"])
            self._assert_no_secrets(json.dumps(case, ensure_ascii=False))

            st, got = http("GET", "/api/v1/audit-cases/HTTP-CASE-1")
            self.assertEqual(st, 200)
            self.assertEqual(got["case_id"], "HTTP-CASE-1")

            st, path_case = http(
                "POST", f"/api/v1/receipts/{rid}/reconstruct",
                {"listed_entries": [{"lane_id": "TOL-1105"}]},
            )
            self.assertEqual(st, 200)
            self.assertEqual(
                {v["lane_id"]: v["disposition"] for v in path_case["verdicts"] if v["on_old_list"]},
                {"TOL-1105": "recall_missed"},
            )

            st, nf = http("POST", "/api/v1/audit-cases", {"receipt_id": "GRD-MISSING", "entries": [{"lane_id": "TOL-1101"}]})
            self.assertEqual(st, 404)
            self.assertIn("TOL_RECEIPT_NOT_FOUND", nf["error"])

            st, nf_ev = http("GET", "/api/v1/receipts/GRD-MISSING/ranking-evidence")
            self.assertEqual(st, 404)
            self.assertEqual(nf_ev["error"], "TOL_RANK_EVIDENCE_NOT_FOUND")

            st, routes = http("GET", "/routes")
            self.assertEqual(st, 200)
            route_paths = {r["path"] for r in routes["routes"]}
            self.assertIn("/api/v1/audit-cases", route_paths)
            self.assertIn("/api/v1/receipts/<receipt_id>/reconstruct", route_paths)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)


class TestOldListParsing(unittest.TestCase):
    def test_parse_multiple_shapes_and_cli_override(self) -> None:
        from tollappeal.audit_case.redaction import tol_parse_old_list_payload

        parsed = tol_parse_old_list_payload(["TOL-1101", {"lane_id": "TOL-1102", "rank": 1}])
        self.assertEqual([e["lane_id"] for e in parsed["entries"]], ["TOL-1101", "TOL-1102"])
        self.assertEqual(parsed["entries"][1]["claimed_rank"], 1)

        parsed2 = tol_parse_old_list_payload(
            {"receipt_id": "GRD-X", "listed_entries": [{"item_id": "TOL-1103", "rank": "4"}], "appeal_text": "原话" * 10},
            cli_lanes=[{"lane_id": "TOL-1103", "claimed_rank": 9}],
            cli_receipt_id="GRD-CLI",
            cli_case_id="CASE-CLI",
        )
        self.assertEqual(parsed2["receipt_id"], "GRD-CLI")
        self.assertEqual(parsed2["case_id"], "CASE-CLI")
        self.assertEqual(parsed2["entries"][0]["claimed_rank"], 9)
        self.assertIn("原话", parsed2["appeal_statement"])

        with self.assertRaises(ValueError):
            tol_parse_old_list_payload(12345)


if __name__ == "__main__":
    unittest.main()
