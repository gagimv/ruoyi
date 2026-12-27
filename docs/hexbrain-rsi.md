# HexBrain 情报库移植、专家 Agent 可见/调用适配与 Agent RSI Harness 自进化

本文档说明本次移植与改造的设计、数据资产、接口、运行时接线及安全不变量。

## 1. HexBrain 全量数据资产移植（不做裁剪）

HexBrain（上游 `https://github.com/hackerspider1/hexbrainai.com`）的核心资产全部移植到 PostgreSQL 与运行时工具层：

| 数据资产 | 存储位置 | 内置与在线来源 |
| --- | --- | --- |
| 全量公开报告元数据（15,316 条） | `biz_hb_report` | 内置开放数据集 `reddelexc/hackerone-reports` 种子（`hexbrain_reports_seed.json.gz`），`seed_all` 幂等 upsert |
| 全文 write-up（`vulnerability_information`） | `biz_hb_report.body` + `biz_hb_section` 段落 | ① 随包内置真实预抓 write-up 种子（`hexbrain_writeups_seed.json.gz`）；② 服务端可续传后台全文同步器从 `https://hackerone.com/reports/{id}.json` 持续抓取补齐全部 1.5 万篇（进度持久化在 PG `biz_hb_meta`，跨重启/跨接棒自动续跑） |
| 绕过库（WAF/CSP/2FA/过滤/SSRF 白名单/补丁绕过等 17 类） | `biz_hb_report_tag`（标签）+ `biz_hb_report_ref`（补丁引用链）+ `biz_hb_section`（绕过段落） | 忠实移植 `tagReport` / `referencedReports` / `passages` / `payloads`；每次写入全文自动切分索引，也支持 `rebuild_missing_index` 增量与 `rebuild_all_index` 全量重建 |
| Payload 库（PayloadsAllTheThings 64 主题 2,020 段落） | `biz_hb_technique` | 内置全量种子（`hexbrain_patt_seed.json.gz`）+ 在线同步器下载 PATT zip 用纯 Rust ZIP/gzip 解析器切分更新（保留 `PayloadsAllTheThings by Swissky and contributors (MIT licence)` 署名） |
| CVE 检测项（5,120 套 nuclei 模板）+ CISA KEV + EPSS | `biz_hb_cve`（`template` 完整 YAML、`check_summary` 请求与阳性判据、`kev`/`kev_added`/`kev_ransomware`/`kev_action`、`epss`/`epss_pct`） | 内置种子 6,365 条 CVE（含 1,245 条无 nuclei 模板的 KEV 条目，EPSS 覆盖 6,363 条）；在线同步器纯 Rust 解析 nuclei zip、KEV JSON、EPSS `.csv.gz` 并合并 upsert（不抹除用户额外导入的条目） |
| Chaos 公开子域清单 | `biz_hb_program_asset`（元数据 + `hosts_text` 正本） | 内置 79 个项目共 864,123 个真实子域种子；`hosts_text` 存于 PG（TOAST 自动压缩，跨环境/跨 `data_dir` 一致），内存缓存加速过滤；磁盘 `{data_dir}/hexbrain/subdomains/{handle}.txt.gz` 作为附加副本 |
| 项目 logo | `biz_hb_program.logo_url` / `logo_file` | 全文详情同步自动收集 `team.profile_picture_urls`；logo 同步器下载图片（严格限制 `hackerone-user-content.com` / `hackerone.com` 域名、2MB 上限）落盘并通过公开接口 `/business/hexbrain/public-logo/{file}` 提供 |

### 限速与 SSRF 防护（在线同步器）
- 全文抓取默认间隔 `gapMs=1100`（约 50 篇/分钟），遇 `429` 冷却 65s 并分片 sleep（取消 1s 内生效），连续重试超限暂停并冷却 180s 后自动续跑；遇 `403` 立即停止本进程批次（不 hammer 上游站点）。
- 全部在线请求仅允许 `https` + 域名白名单（`hackerone.com`、`codeload.github.com`、`cisa.gov`、`epss.empiricalsecurity.com`、`chaos-data.projectdiscovery.io` 等），禁非默认端口、禁嵌入凭证；HTTP 重定向每一跳同样校验白名单，防止 `302` 跳到云元数据或内网地址。
- 后台自动全文同步（`details_auto_enabled`）默认关闭，保证 CI 与测试环境零外网随机副作用；在界面或接口开启后状态持久化在 PG，服务重启自动恢复续跑。

## 2. 11 个只读工具与调用入口

11 个工具（Schema 定义在 `ruoyi_domain::hexbrain::tool_specs()`，实现于 `ruoyi_store::hexbrain::run_tool`）：
`hexbrain_list_classes`、`hexbrain_search_reports`、`hexbrain_get_report`、`hexbrain_get_testing_playbook`、`hexbrain_get_program_history`、`hexbrain_find_bypasses`、`hexbrain_find_payloads`、`hexbrain_plan_tests`、`hexbrain_find_cves`、`hexbrain_get_attack_surface`、`hexbrain_get_cve`。

暴露面：
1. **Agent 领域工具**：全部加入 `domain_tool_specs()` 与 `FORCED_READONLY_TOOLS`（纯本地只读检索），所有专家与 Planner 默认可在 `ModelRequest.tools` 中看到并通过 `AgentToolExecutor` 调用（自动走 Contract-1、工具覆写与审计，返回值包裹 `<UNTRUSTED_TOOL_OUTPUT>` 不可信隔离信封）。`search_tools` 同样可按 BM25 检索它们。
2. **平台 REST**：`/business/hexbrain/tools`（工具 Schema 列表）、`POST /business/hexbrain/tools/{tool}`（统一调用）以及 11 个对齐原版 `/api/v1/<tool>` 语义的 REST 路径（`/classes`、`/reports`、`/reports/{id}`、`/playbook`、`/program-history`、`/bypasses`、`/payloads`、`/plan`、`/cves`、`/cves/{id}`、`/surface`）。
3. **平台对外 MCP（`/api/mcp`）**：新增 `ruoyi_hexbrain` 薄封装直达全部 11 个工具。

## 3. 内置 HexBrain 专家与【专家 Agent 可见和调用适配】

内置 3 个领域专家写入 `biz_agent`（默认启用，重启幂等）：
- `hexbrain_analyst`（报告情报与测试规划）：`hexbrain_analyst` 侧重 `plan_tests` / `get_testing_playbook` / `get_report` / `get_program_history`。
- `hexbrain_bypass`（绕过与 Payload）：侧重 `find_bypasses` / `find_payloads` 与授权范围内的对比验证。
- `hexbrain_cve`（CVE 核验与子域攻击面）：侧重 `find_cves` / `get_cve`（含 nuclei 模板解析）与 `get_attack_surface`。

同时新增 2 个 Agent 内部工具：
- `list_experts`（只读，加入 `FORCED_READONLY_TOOLS`）：让任意 Agent 查询全部可用专家的描述、有效工具数、HexBrain 覆盖与路由关键词。
- `call_expert`（点对点调用专家）：在任务上下文内同步调用指定专家子循环并返回结论（自身结果同样包裹不可信隔离信封）。内置执行类专家种子已幂等补齐 `call_expert`；未配置白名单的默认角色自动拥有；自定义白名单专家可在工具白名单中勾选；支持 `biz_tool_override` 全局停用。

### 可见性修复点（原有断点与适配）
1. **契约白名单与 Schema 同源**：所有工具集合均来自 `agent_base_allowed_names` / `domain_tool_specs()`，不存在「列表里配了工具但运行时契约守卫拦截」的断点。
2. **Planner 专家认知增强**：原 Planner prompt 只列 `agent_key`，现改为列出 `agent_key（description 摘要）` 并告知 `hexbrain_*` 只读情报工具可用，显著提升 `@专家key` 显式指派准确率。
3. **关键词路由不再只认 6 个硬编码专家**：`biz_agent` 新增 `route_keywords` 列。原 6 个硬编码专家打分保持不变；DB 中配置了 `route_keywords` 的启用专家按专属词命中打分（`hits*12`），仅在得分严格高于当前最佳内置路由分且专家启用时胜出——不会把普通「端口扫描 / 指纹识别」抢走，也不破坏现有路由测试。

### 可调用性四通道
1. **Planner 派单**：行首 `@专家key`（经 `parse_planner_line` 校验专家存在且启用）+ `route_keywords` 自动路由（`select_agent_for_intent`）。
2. **Agent 互相调用**：`call_expert` 工具内部调用 `expert::invoke_expert`。安全保护：嵌套深度上限 `MAX_EXPERT_DEPTH = 2`、禁止自调用、调用链 `chain` 防环检测；子专家调用记录在 `biz_expert_invocation` 表并写活动流水。
3. **HTTP 接口**：
   - `GET /business/experts`、`GET /business/experts/{key}`（权限 `business:agent:list`）：返回有效工具集、Schema 工具集、HexBrain 工具覆盖、`invokeExpose`、`routeKeywords`、当前 Harness 版本与调用统计；
   - `PUT /business/agents/{key}/invoke-config`（权限 `business:agent:edit`）：设置 `invokeExpose` 开关与 `routeKeywords`；
   - `POST /business/experts/{key}/invoke`（权限 `business:task:run` + `ensure_task_visible` 数据范围校验）：参数 `taskId` / `instruction` / `context` / `maxTurns` / `timeoutSecs`；
   - `GET /business/experts/{key}/invocations`：调用记录查询，逐条按 `ensure_task_visible` 过滤数据权限。
4. **对外 MCP**：`ruoyi_list_experts`（`business:agent:list`）与 `ruoyi_call_expert`（`business:task:run` + `ensure_task_access`）。

所有专家点对点执行均使用 `HarnessRuntime` + `AgentToolExecutor`（Scope/拦截审批/`command_scope_guard`/工具契约守卫全保留），`planner` 角色直调强制 `policy_override = planner_allowed_tools`（禁 bash）。前端 `Agent` 卡片新增「调用」按钮直达「专家调用」页面，并提供 `专家调用`、`HexBrain 情报` 两个独立导航页。

## 4. Agent RSI Harness 自进化改造（融合 4 个参考项目）

| 参考项目 | 移植并落地的机制 | 代码落点 |
| --- | --- | --- |
| **RRSI**（google-research/rrsi） | `K` / `K_STR` 组件集合与 `novelty`（标签必须有真实字段 diff 证据 `normalize_component`）；余弦退火预算 `edit_budget`；编辑历史 `L_t` 与 `T_t`/`g_t`/`B_t` 剪枝集、`stall_flag` 与停滞探索指令（未测组件预留槽位）；确定性 Critic precheck（凭证、IP/特定 CVE/任务标记硬编码泄漏、安全绕过措辞、无界工作、预算超限）+ 可选 LLM Critic；`aggregate` 缺失 trial 记 0 入完整分母；Algorithm 2 噪声调整地板 `S* - delta`、成本规则 `delta_C <= beta0 + beta1*dS` 与噪声带内 shaped 规则、非补偿领域 guards（out-of-scope 尝试增加 / 未验证声称率上升 / 崩溃率激增一票否决） | `ruoyi_domain::rsi` 纯函数 + `ruoyi_server::rsi` 编排 |
| **Harness²**（google-research/harness2） | 任务级递归 **Propose–Probe–Compose**：针对目标探针提出不变量与领域候选补丁 → 在同一探针上对比执行行为差异（无需 ground-truth 的 `behavioural_contrast`：奖励变化、回合数变化、token 成本变化、行为 notes）→ 按探针证据逐字段择优合成候选 genome；Harness 层递归：经验反思器把探针证据支持的 lesson 写入持久 `biz_harness_lesson`，开启 `memoryRecallEnabled` 的 genome 在运行时自动注入匹配 lessons | `rsi::refine_task_harness` + `runtime_prompt_additions` |
| **ModularRSI**（IQuestLab/ModularRSI） | 五大模块映射到 genome 字段组件；**树级门禁** `smoke` / `activation` / `routing` 与变更局部门禁 `review` 分离；`gates_after_rebase` 规则（rebase 后 diff 字节不变则 `review` 可复用，`smoke`/`activation`/`routing` 必须在新合并树上重跑）；跨批泛化：晋升前自动跑 `heldout` 评测集做 OOD 非退化校验；任务 pin `harness_version_id` 保证评估与执行期间 Harness 冻结 | `rsi::tree_gates` / `promote_version` / `genome_for_agent` |
| **Meta-Harness**（stanford-iris-lab/meta-harness-tbench2-artifact） | **环境预引导（environment bootstrapping）**：`envBootstrap` genome 字段开启时，运行前注入「环境预引导快照」（任务目标、已批准 Scope 白名单、RoE 约束、已知资产 Top 摘要、近期事实）跳过前期 2-5 个环境探索回合 | `rsi::env_bootstrap_snapshot` + `engine::execute_intent` 接线 |

### 运行时真实生效路径（不是只存元数据）
- `genome_for_agent(state, agent_key, task_id)` 先查任务 pin 的 `harness_version_id`（>0 优先），否则查专家专属谱系 `expert:<agent_key>` 的 active（若存在），否则查全局 `default` 谱系 active。
- 当解析出的 genome 为基线 H0（与 `HarnessGenome::default()` 完全一致）时不做任何覆盖，保证平台原行为 100% 兼容。
- 非基线 genome 会同时应用于主引擎 `execute_intent`（`max_turns` / `max_duration_secs` / `tool_output_limit` / `engine_hints` / `stop_gate` / `idle_stop` 参数覆盖、`extra_note` 追加工具/上下文/专家策略提示、`env_bootstrap` 快照注入）以及 `expert::invoke_expert` 专家点对点执行。

### 数据表
`biz_harness_version`（版本与 genome/编辑/critic/门禁/eval/heldout JSON）、`biz_harness_lineage`（谱系 active 指针、`s_best`、`auto_promote` 默认 0）、`biz_harness_lesson`（经验 lessons）、`biz_rsi_eval_case`（evolve / heldout 隔离评测集）、`biz_rsi_eval_run`（评估批次与聚合分 `S` / 成本 `C` / 缺失数）、`biz_rsi_history`（每 edit 一条的 RRSI 账本，含 `lineage_id` 跨 run 累积）、`biz_rsi_run`（可断点恢复的进化 run）。

### 晋升与回滚安全
- 晋升 `promote_version`：
  1. 拒绝 `status` / `critic` 为 rejected 的版本；
  2. 若 `parent_id != 当前 active_version_id`，先将候选字段 patch 合并到最新 incumbent 上执行 rebase，并对合并树重跑 `smoke/activation/routing` 与确定性 `review` 预检；
  3. 必须存在 evolve 评估分（`allow_heldout_sim` 时可先补跑 sim 评估）；
  4. 跑 `heldout` sim 评测并与 incumbent 已记录的 heldout 分比较（非退化容差 `delta=0.03`），回退超容差直接拒绝晋升；
  5. 事务内 `SELECT ... FOR UPDATE` 行锁 + 乐观 CAS 校验 `expected_active_id`（`Db::cas_promote_harness`），防并发晋升互相覆盖；旧 active 标记 `retired` 保留可回滚。
- 回滚 `rollback_lineage`：同样走事务行锁与乐观 CAS（`Db::cas_rollback_harness`），默认回退当前 active 的 `parent_id` 或指定 `toVersionId`；新启动的执行立即使用回滚后的 genome，已 pin 在任务上的在跑版本不漂移。

### 权限点与前端页面
- RSI 路由权限：读 `business:harness:query`、运行评估与进化 `business:harness:run`、提案/晋升/回滚/经验与用例维护 `business:agent:edit`。
- 新增前端页面：
  - `专家调用`（`#/experts`）：全平台专家可见性与点对点调用中心；
  - `HexBrain 情报`（`#/hexbrain`）：11 工具交互检索、同步控制、项目 Logo 卡片、JSON 导入；
  - `RSI 自进化`（`#/rsi`）：谱系管理、进化 run 控制、版本 Diff 与晋升/回滚、RRSI 历史/探索/剪枝、Harness² 精炼、经验 lessons 与评测集。

## 5. 数据批量导入工具与来源署名

- `scripts/hexbrain_import.py`（仅标准库）：支持从原版 HexBrain SQLite `data/hexbrain.db`（连同 `data/subdomains/<handle>.txt.gz`）导出完整 JSON bundle，并分块 POST 到平台 `/business/hexbrain/import`（`business:task:edit` 权限）。也可在 `HexBrain 情报` 页面直接上传 JSON 导入。
- 数据与内容来源（模板仅作为文本存储，不执行其中任何脚本）：
  - 报告公开披露信息：HackerOne（报告归原作者与披露项目所有）；开放报告索引数据集 `reddelexc/hackerone-reports`。
  - PayloadsAllTheThings by Swissky and contributors（MIT licence）：https://github.com/swisskyrepo/PayloadsAllTheThings 。
  - nuclei-templates（MIT licence）仅作为 CVE 检测文本参考：https://github.com/projectdiscovery/nuclei-templates 。
  - CISA Known Exploited Vulnerabilities (KEV) Catalog、FIRST EPSS（EPSS 分数）。
  - 子域名：ProjectDiscovery Chaos 公开数据集（`https://chaos-data.projectdiscovery.io`）；子域名存在不等于在授权 Scope 内，所有工具返回均显式标注 `in_scope_guaranteed=false`。
  - 概念来源：RRSI、Harness²（Apache-2.0，Google Research）；ModularRSI（算法机制参考并以独立 Rust 实现；其原代码/内容遵循 CC BY-NC 4.0，本项目未复制其 Python 源码或模块库文件）；Meta-Harness 环境引导思路参考公开 artifact 说明。
