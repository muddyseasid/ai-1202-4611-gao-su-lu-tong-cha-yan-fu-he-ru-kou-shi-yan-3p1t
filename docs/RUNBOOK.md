# 高速绿通查验复核入口实验运行与验收手册

## 1. 本地直接运行（零装包）

```bash
PYTHONPATH=src python3 -m tollappeal init-db --force
PYTHONPATH=src python3 -m tollappeal status
PYTHONPATH=src python3 -m tollappeal route-appeal --query "活鱼水车申诉 水产" --at "2026-12-02T10:00:00Z"
PYTHONPATH=src python3 -m tollappeal demo-dirty
```

## 2. 本地测试验证

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -p "test_*.py" -v
pytest -q
```

## 3. 容器化启动与重启持久化检查

```bash
docker compose up -d --build
curl -s http://127.0.0.1:18250/healthz
curl -s http://127.0.0.1:18250/routes
docker compose restart
curl -s http://127.0.0.1:18250/api/v1/editions
docker compose down -v --remove-orphans
```

## 4. 常见问题排查

- **409 冲突（目录发布或回滚失败）**：先请求 `GET /api/v1/editions` 获取最新 `catalog` 世代号，再填入 `expected_generation`。
- **409 陈旧回执（反馈被拒）**：词典、目录、禁售约束或遥测读数之一发生过更新，需重新调用 `/api/v1/appeals` 获取新回执。
- **SQLite 路径覆盖**：通过环境变量 `TOLLAPPEAL_DB_PATH` 或命令行 `--db` 指定独立数据文件路径。

## 5. 司机持旧清单申诉的稽核回放（M8）

标准处置链路（CLI）：

```bash
# 1) 用司机旧清单对应的原查询拿到回执（查询时已自动冻结最小化排序证据）
PYTHONPATH=src python3 -m tollappeal route-appeal \
  --query "活鱼水车申诉 水产" --at "2026-12-02T10:00:00Z" \
  --zone "华东主线" --subject-id "driver-8821"

# 2) 目录改版后，凭回执 + 旧清单申诉包生成稽核案卷（申诉原话只做指纹，不落证据）
PYTHONPATH=src python3 -m tollappeal audit-case \
  --receipt-id GRD-XXXXXXXXXXXX \
  --list-file sample_data/audit_old_list.json \
  --export /tmp/audit_case.json
# 或直接列候选：--lane TOL-1102:1 --lane TOL-1101:2 --lane TOL-1105:3
```

HTTP 等价形态：

```bash
curl -s http://127.0.0.1:18250/api/v1/receipts/GRD-XXXXXXXXXXXX/ranking-evidence
curl -s -X POST http://127.0.0.1:18250/api/v1/audit-cases \
  -H 'Content-Type: application/json' \
  -d '{"receipt_id":"GRD-XXXXXXXXXXXX","appeal_text":"<司机申诉原话，不会入卷>",
       "entries":[{"lane_id":"TOL-1102","claimed_rank":1},{"lane_id":"TOL-1105","claimed_rank":3}]}'
```

案卷关键字段与判定口径：

- `receipt_verification.authentic`：回执摘要与编号重算通过即验真；`edition_drift_slots` 标出改版/写入导致的世代漂移（旧回执稽核不因此被拒）。
- `verdicts[].disposition`：`included`（入榜，`actual_rank` 为回执名次，`score_gap` 为与榜首分差）、`ranked_out`（排序落选，附 `detail.exclusion_stage=TOL_RANK_CUTOFF_BY_LIMIT|TOL_ARM_MUTEX_FILTERED` 与召回名次/分差）、`recall_missed`（漏召回，分区池排除时 `reason_code=TOL_RECALL_ZONE_POOL_EXCLUDED`）、`policy_blocked`（禁售/时段/授权拦截）、`not_in_catalog`（绑定快照缺失，改版后新增为 `TOL_LANE_ADDED_AFTER_RECEIPT_EDITION`）。
- `reproduction.consistent`：按回执绑定的 `catalog` 快照与查询截止点纯函数回放，名次序列与逐行分差（容差 1e-4）必须与冻结证据一致。
- `telemetry_basis.excluded_readings`：晚于查询时刻到达/采样的耗时读数及原因码；当时信号值见 `telemetry_basis.signals`。
- `privacy.status=TOL_PRIVACY_CLEAN`：案卷序列化结果不含申诉原话整句与车牌/电话/证件 PII；`appeal_statement_digest` 保留原话指纹供案卷链核对。

