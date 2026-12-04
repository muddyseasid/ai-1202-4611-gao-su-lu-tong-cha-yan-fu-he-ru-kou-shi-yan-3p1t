#!/usr/bin/env bash
# M8 旧清单申诉稽核回放端到端演示：
# 初始化 -> 司机原查询（自动冻结排序证据）-> 凭旧清单申诉包稽核 -> 目录改版后再次稽核复现原名次分差。
# 仅使用 Python 3.11 标准库与仓库样例数据，不依赖 Docker / 第三方包。
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
WORK="$(mktemp -d -t tollappeal-audit-demo-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
export PYTHONPATH="$ROOT/src"
export TOLLAPPEAL_DB_PATH="$WORK/ledger.sqlite3"

PY="${PYTHON:-python3}"

echo "== 1. 初始化基线数据（含晚于 10:00 查询时刻到达的 TOL-1102 980ms 读数） =="
"$PY" -m tollappeal init-db --force >/dev/null

echo "== 2. 执行司机当时的绿通复核查询（华东主线 / driver-8821 / limit=5） =="
"$PY" -m tollappeal route-appeal \
  --query "活鱼水车申诉 水产" --at "2026-12-02T10:00:00Z" \
  --zone "华东主线" --subject-id "driver-8821" \
  > "$WORK/query.json"
RID="$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["receipt"]["receipt_id"])' "$WORK/query.json")"
echo "   receipt_id=$RID"

echo "== 3. 稽核收到旧清单申诉（样例包含司机申诉原话与车牌/电话，不得入卷） =="
"$PY" -m tollappeal audit-case --receipt-id "$RID" \
  --list-file "$ROOT/sample_data/audit_old_list.json" \
  --case-id DEMO-CASE-BEFORE-REVAMP \
  --export "$WORK/case_before.json" > "$WORK/audit1.json"

"$PY" - <<'PYCHECK' "$WORK/audit1.json"
import json, sys
c = json.load(open(sys.argv[1], encoding="utf-8"))
assert c["receipt_verification"]["authentic"], "回执验真失败"
assert c["reproduction"]["consistent"], "回放复现不一致"
assert c["privacy"]["status"] == "TOL_PRIVACY_CLEAN", c["privacy"]
listed = {x["lane_id"]: x for x in c["verdicts"] if x["on_old_list"]}
allv = {x["lane_id"]: x for x in c["verdicts"]}
assert listed["TOL-1102"]["disposition"] == "included" and listed["TOL-1102"]["actual_rank"] == 1
assert listed["TOL-1101"]["disposition"] == "included" and listed["TOL-1101"]["actual_rank"] == 2
assert abs(listed["TOL-1101"]["score_gap"] - 0.089049) < 1e-5
assert listed["TOL-1105"]["disposition"] == "recall_missed"
assert allv["TOL-1104"]["disposition"] == "policy_blocked"
assert c["telemetry_basis"]["late_arrival_readings_excluded"]
print("   验真/分类/分差/截止点/隐私断言全部通过")
PYCHECK

echo "== 4. 复核入口目录改版（TOL-1102 改名改分 + 新增 TOL-1106，catalog gen 1->2） =="
cat > "$WORK/revamp.json" <<'JSON'
[
  {"item_id":"TOL-1102","title":"鲜活水产绿通查验复核 视频连线复核入口（目录改版）","zone":"华东主线","code":"GRN-AQUA-B","tags":["鲜活水产绿通查验复核","实验组","视频","水产"],"base_metric":210.0,"base_score":0.99,"exposure_pos":2,"is_new":true,"arm":"treatment","window_start":"2026-01-01T00:00:00Z","window_end":"2027-06-01T00:00:00Z"},
  {"item_id":"TOL-1106","title":"鲜活水产绿通查验复核 改版新增语音辅助入口","zone":"华东主线","code":"GRN-AQUA-D","tags":["鲜活水产绿通查验复核","语音","对照组","水产"],"base_metric":160.0,"base_score":0.97,"exposure_pos":2,"is_new":true,"arm":"control","window_start":"2026-01-01T00:00:00Z","window_end":"2027-06-01T00:00:00Z"}
]
JSON
"$PY" -m tollappeal stage --batch-id demo-revamp --input "$WORK/revamp.json" --at "2026-12-02T11:00:00Z" >/dev/null
"$PY" -m tollappeal publish --batch-id demo-revamp --expected-gen 1 --at "2026-12-02T11:05:00Z" >/dev/null

echo "== 5. 改版后对同一旧回执再次稽核：仍按 gen1 快照复现原名次与分差 =="
"$PY" -m tollappeal audit-case --receipt-id "$RID" \
  --list-file "$ROOT/sample_data/audit_old_list.json" \
  --case-id DEMO-CASE-AFTER-REVAMP \
  --export "$WORK/case_after.json" > "$WORK/audit2.json"

"$PY" - <<'PYCHECK' "$WORK/audit2.json" "$WORK/case_after.json"
import json, sys
c = json.load(open(sys.argv[1], encoding="utf-8"))
blob = open(sys.argv[2], encoding="utf-8").read()
assert c["receipt_verification"]["authentic"], "改版后回执仍应验真"
assert c["receipt_verification"]["edition_drift_slots"] == ["catalog"]
assert c["catalog_reproduction"]["bound_catalog_generation"] == 1
assert c["catalog_reproduction"]["live_catalog_generation"] == 2
assert c["reproduction"]["consistent"] and c["reproduction"]["max_score_abs_delta"] == 0.0
v = {x["lane_id"]: x for x in c["verdicts"] if x["on_old_list"]}
assert v["TOL-1102"]["actual_rank"] == 1 and abs(v["TOL-1102"]["final_score"] - 1.982656) < 1e-5
assert abs(v["TOL-1101"]["score_gap"] - 0.089049) < 1e-5
assert v["TOL-1105"]["disposition"] == "recall_missed"
for secret in ("王建国", "沪BD12345", "13800138000", "稽核同志您好"):
    assert secret not in blob, f"案卷泄漏 {secret}"
print("   改版后原名次/分差零漂移复现，且案卷不含申诉原话/PII")
PYCHECK

echo "== 演示完成：全部断言通过（临时库与案卷位于 $WORK，脚本退出后自动清理） =="
