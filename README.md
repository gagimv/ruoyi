# ruoyi（若依）— Rust 重构的 AI 自主渗透测试平台

语言 / Language: [中文](README.md) · [English](README.en.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Русский](README.ru.md) · 许可证 [LICENSE](LICENSE)（AGPL-3.0 全文）

> 基于 **Pojun（破军）** 的业务能力，吸收 **HarnessMM** 的可执行决策图（EDG / GDR / CCS）与 **FreeHand** 的极简运行时理念，使用 Rust 全量重构；框架更名为 **ruoyi（若依）**，HTTP 接口对齐 `ruoyi-api.md` 的若依风格；所有 Agent 间对话强制使用 **BabelTele（巴别语）** 协议，报告撰写与漏洞详情使用中文自然语言。

> 🗄️ 数据库使用**外部 PostgreSQL**（`DATABASE_URL` / `RUOYI_PG_DSN`），适配 GitHub Actions 等无状态环境：Action 每次接棒/重启只连接远程库，业务数据不会随运行结束而丢失。
>
> 🧩 **前后端分离**：前端（`frontend/`）部署在 **Cloudflare Workers**（静态资源 + `/api` 同源反向代理）；后端 `ruoyi serve` 运行在 **GitHub Actions**，通过 **Cloudflare Tunnel** 暴露给 Worker；登录会话也持久化在 PostgreSQL，后端 Action 重启后前端无需重新登录。

> ⚠️ 仅限授权安全测试。所有主动探测能力必须在书面授权的目标范围内使用。

---

## 1. 设计理念融合

| 来源 | 核心思想 | 在 ruoyi 中的落地 |
|------|----------|-------------------|
| **HarnessMM** | 把 harness 建模为**可执行决策图（EDG）**，用**守卫决策复用（GDR）**与**认证回调替换（CCS）**跳过可预测的模型慢调用，用完整 Token 账本量化节省 | `ruoyi-harness::edg`（10 节点 / 13 边的渗透 Harness 图）、`gdr`（决策库准入：链深 ≥ 3、体积 ≤ 8192B、净节省 > 1024 token）、`ccs`（`certified-native-substitution/v1` 证书）、`meter`（Token 账本与成本估算） |
| **FreeHand** | 把决定权交给模型：约 200 词运行时说明、**唯一 `bash` 工具**、模型可编辑自己的上下文文件；不设 plan mode / todo / 子 Agent 工具 / 自动压缩 | `ruoyi-harness::freehand`（201 词 `RUNTIME_PROMPT`、`bash` 工具 Schema、可编辑 JSON transcript、每回合 footer）、`runtime`（单循环：加载模型编辑后的上下文 → GDR 快速路径 → 慢路径模型调用 → 执行 bash） |
| **BabelTele** | BT-Spec v1.0：Omnilingual Token Minimization、关系图坍缩、零码本自恢复；`babeltele/1.0` JSON-RPC 信封；三层确定性审计网关 | `ruoyi-babeltele`：`BT-L0`~`BT-L3` 四级编译、六类算子坍缩、硬数据实体逐字保留（保真闸门 `entity_retention == 1.0`）、`content_encoding: "babeltele/1.0"` 信封、Tier-1 硬锚点 / Tier-2 结构 / Tier-3 护栏审计、SMFT T1/T2/T3 记忆折叠 |
| **Pojun（破军）** | planner/worker 多 Agent、目标闸门、证据分级、范围控制、三层拦截、中文交付 | `ruoyi-domain`（范围授权谓词、拦截规则、L1–L4 证据门槛、中文报告/漏洞详情生成）、`ruoyi-store`（PostgreSQL 持久化 + 种子数据）、`ruoyi-server`（若依 API + 业务扩展接口） |

### 1.1 BabelTele 强制通信策略

```
┌──────────────┐   planner → worker（任务派发）        ┌──────────────┐
│   Planner    │ ───────────────────────────────────▶ │    Worker    │
│  （规划者）   │   content_encoding=babeltele/1.0      │  （执行者）   │
└──────────────┘   三层审计网关 + 硬锚点逐字复核          └──────┬───────┘
       ▲                                                      │
       │   worker → planner（事实回报，BabelTele 压缩）          │
       └──────────────────────────────────────────────────────┘
                                                              │ finding_detail（中文豁免）
                                                              ▼
┌──────────────┐   report（中文自然语言，NATURAL-ZH）     ┌──────────────┐
│   Reporter   │ ───────────────────────────────────▶ │   用户/运营者  │
└──────────────┘   natural_language_exempt=report        └──────────────┘
```

- **Agent 间对话（`channel=agent`）**：`BabelChannel::seal_agent` 自动编译为 BabelTele，过保真闸门与三层审计网关；Tier-3 护栏**拒收纯中文自然语言散文**（`cjk_ratio > 0.35 && operators < 2` 直接判定为未编码对话）。
- **报告撰写（`channel=report`）** 与 **漏洞详情（`channel=finding_detail`）**：保持中文自然语言，使用 `bt_tier: "NATURAL-ZH"` + `natural_language_exempt` 标记，仍封装在统一 `babeltele/1.0` 信封内并过同一审计网关（要求足够的中文占比）。
- 所有消息落库 `biz_babel_message`，可经 `/business/babel/*` 查询、审计、回译与统计。

### 1.2 Harness 运行流程（离线 Mock 演示可完全复现）

```
turn 1  慢路径：模型探测 /api/health，并内联 <CHISEL_PLAN> 决策库（A/B/C 三级未来回调）
        → 执行 bash 健康检查 → 原生回执
turn 2  GDR 准入通过 → CCS 替换候选 A（跳过 slow-turn-2）→ 执行 /api/users?userId=2 探测
turn 3  CCS 替换候选 B → 登记 IDOR 证据
turn 4  CCS 替换候选 C → 确认证据落盘
turn 5  无合格候选 → 慢路径：模型给出中文总结并结束
```

实测账本（`ruoyi harness demo` / `POST /business/task/{id}/run`）：

| 指标 | 数值 |
|------|------|
| 回合数 | 5 |
| 慢模型调用 | 2 次（root + final） |
| GDR 命中 / CCS 替换 | 3 次，证书链 `slow-turn-2` → `slow-turn-3` → `slow-turn-4` |
| 决策库准入 | chain_depth=3 ≥ 3，bytes=934 ≤ 8192 |
| 基线 token / 实际 token | 5520 / 2040 |
| **节省 token** | **3480（63.04%）** |

---

## 2. 工作区结构

```
ruoyi/
├── Cargo.toml                 # workspace（resolver=2）
├── crates/
│   ├── ruoyi-core/            # 若依统一响应 {msg,code,data}、分页 {total,rows,code,msg}、PBKDF2、HS512 JWT、配置
│   ├── ruoyi-babeltele/       # BT-Spec v1.0：词表(内嵌 lexicon.json)、编译器、回译、保真闸门、信封、审计网关、SMFT
│   ├── ruoyi-harness/         # EDG、GDR、CCS、Token 账本、FreeHand 极简运行时、AgentBus、Mock/OpenAI 兼容 Provider
│   ├── ruoyi-domain/          # 任务/目标/意图/资产/漏洞/证据/范围/拦截规则、证据分级、中文报告生成、轻量 OOXML(.docx)、启发式规划/裁判/目标闸门、内置 Playbook/技能/情报
│   ├── ruoyi-store/           # PostgreSQL（postgres + native-tls）：若依系统表 sys_* + 破军业务表 biz_*、迁移、种子数据、专用 DB 工作线程
│   ├── ruoyi-server/          # axum HTTP 服务：认证/MFA、/system、/monitor、/tool、/common、/business 路由；自主任务引擎(engine.rs)、LLM 通道池(llm.rs)、工具/流量/审批(tools.rs)、平台化扩展(platform2.rs)
│   └── ruoyi-cli/             # 二进制 `ruoyi`：serve / migrate / bt / harness demo / harness graph / version
├── frontend/                  # Cloudflare Workers 前端：wrangler.toml + src/worker.js（/api 反向代理）+ public/ 若依风格控制台 SPA + dev-server.mjs + smoke.mjs
├── Dockerfile                 # 多阶段构建（rust builder → debian slim 运行镜像）
├── docker-compose.yml         # PostgreSQL 16 + ruoyi（自动 migrate + serve）
├── install.sh                 # 一键安装脚本（预编译二进制或 cargo 源码构建）
├── .env.example               # 全部环境变量模板（含 P2 遥测/自更新/hostd/更新源）
├── .github/workflows/
│   ├── ci.yml                 # CI：PG service 跑测试 + 远程 PG「接棒探针」job
│   └── backend-tunnel.yml     # 后端在 Actions 运行 + cloudflared 建立 Cloudflare Tunnel（供 Workers 前端调用）
└── docs/DESIGN.md             # 详细设计说明与 Pojun → ruoyi 映射
```

---

## 3. 快速开始

环境要求：Rust 1.100.1（edition 2024）（Windows GNU 工具链本地可用 `RUSTUP_TOOLCHAIN=1.100.1-x86_64-pc-windows-gnu` 覆盖）与一个可访问的 **PostgreSQL 12+**（本地服务、Docker 或远程托管库，如 Neon / Supabase / RDS / 自建）。

```bash
cd ruoyi
cargo build --release                 # 产物 target/release/ruoyi(.exe)

# 1) 准备数据库（本地示例；远程库直接使用其连接串）
#    createdb -h 127.0.0.1 -U postgres ruoyi

# 2) 建表 + 幂等种子数据（admin/admin123、菜单、字典、拦截规则、Agent 档案、演示任务）
export DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/ruoyi?sslmode=disable"
./target/release/ruoyi migrate

# 3) 启动服务（默认 127.0.0.1:8080）
./target/release/ruoyi serve
```

启动时自动幂等建表并写入种子数据：`admin / admin123`（超级管理员）、`ry / admin123`（普通角色）、10 个部门、4 个岗位、120+ 菜单（含「若依渗透」业务菜单）、14 类字典、7 个系统/业务参数、2 条公告、2 个定时任务、8 条内置拦截规则、4 个 Agent 档案（planner/worker/reporter/mainagent）、Mock LLM 通道，以及 1 个带 2 个漏洞、证据和中文报告的演示任务。种子写入显式主键后会自动重置 PostgreSQL 序列，后续新增记录不会主键冲突。

参数 / 环境变量：

| 参数 | 环境变量 | 默认值 | 说明 |
|------|----------|--------|------|
| `--pg-dsn`（别名 `--database-url`） | `DATABASE_URL`（优先）/ `RUOYI_PG_DSN` | `postgres://postgres:postgres@127.0.0.1:5432/ruoyi?sslmode=disable` | **外部 PostgreSQL 连接串**，支持 `sslmode=disable/prefer/require` 等；非 `disable` 时自动走 TLS（native-tls，Linux OpenSSL / Windows SChannel） |
| — | `RUOYI_PG_SSL_ACCEPT_INVALID` | `false` | 跳过 PostgreSQL TLS 证书校验（自签证书/内网调试，生产不建议） |
| — | `RUOYI_CORS_ORIGINS` | `*` | 允许跨域的前端来源（逗号分隔，如 `https://ruoyi-console.xxx.workers.dev`）；Worker 同源代理模式可保持 `*` |
| — | `RUOYI_PUBLIC_BASE_URL` | 空 | 对外公开地址（如 Tunnel 域名 `https://ruoyi-api.example.com`），用于拼接上传文件 URL；留空时按 `X-Forwarded-Proto` + Host 推断 |
| `--addr` | `RUOYI_ADDR` | `127.0.0.1:8080` | 监听地址 |
| `--data-dir` | `RUOYI_DATA_DIR` | `data` | 本地上传文件、任务 transcript、导出目录（可丢弃；业务数据全在 PostgreSQL） |
| `--no-captcha` | `RUOYI_CAPTCHA_ENABLED=false` | 开启 | 关闭验证码（仅本地调试/自动化脚本用） |
| — | `RUOYI_JWT_SECRET` | 内置开发密钥 | 生产务必覆盖 |
| — | `RUOYI_BABELTELE_TIER` | `BT-L2` | 默认 BabelTele 压缩档位 |
| — | `RUOYI_LLM_BASE_URL/API_KEY/MODEL` | 空 | OpenAI 兼容网关（DeepSeek 等） |

### 3.0 GitHub Actions 接棒持久化（远程 PostgreSQL）

GitHub Actions 的每次运行（以及同一 workflow 的不同 job）都是无状态的新容器，本地文件会随运行结束丢失，因此 ruoyi 的全部业务数据（任务、目标、意图、资产、漏洞、证据、范围、拦截规则、报告、Harness 账本/证书、BabelTele 消息、Token 用量、若依系统表）都存放在远程 PostgreSQL：

1. 准备远程 PostgreSQL（Neon / Supabase / Railway / RDS / 自建均可；远程托管库通常要求 `sslmode=require`）。
2. 在仓库 **Settings → Secrets and variables → Actions** 新建 Secret：`RUOYI_PG_DSN`（例如 `postgres://user:pass@host:5432/ruoyi?sslmode=require`）。
3. 在 workflow 中把 Secret 映射为 `DATABASE_URL`（或 `RUOYI_PG_DSN`），`ruoyi migrate` → `ruoyi serve`：

```yaml
jobs:
  run-agent:
    runs-on: ubuntu-latest
    env:
      DATABASE_URL: ${{ secrets.RUOYI_PG_DSN }}
      RUOYI_JWT_SECRET: ${{ secrets.RUOYI_JWT_SECRET }}
      RUOYI_DATA_DIR: data
    steps:
      - uses: actions/checkout@v4
      - run: cargo build --release -p ruoyi-cli --locked
      - run: ./target/release/ruoyi migrate          # 幂等：已存在则只补种子 / 重置序列
      - run: |
          nohup ./target/release/ruoyi serve --addr 127.0.0.1:8080 --no-captcha > ruoyi.log 2>&1 &
          for i in $(seq 1 30); do curl -sf http://127.0.0.1:8080/health && break; sleep 1; done
          TOKEN=$(curl -sf -X POST http://127.0.0.1:8080/login -H 'Content-Type: application/json' \
            -d '{"username":"admin","password":"admin123"}' | jq -r .token)
          # 读取上一轮写入的任务（Action 接棒不丢数据）
          curl -sf "http://127.0.0.1:8080/business/task/list?pageSize=50" -H "Authorization: Bearer $TOKEN" | jq '.total'
          # 新建本轮任务，结果写入远程库供下一轮继续使用
          curl -sf -X POST http://127.0.0.1:8080/business/task -H "Authorization: Bearer $TOKEN" \
            -H 'Content-Type: application/json' \
            -d '{"taskName":"接棒任务","target":"http://127.0.0.1:8080","goal":"验证跨轮次持久化","mode":"mock"}'
```

仓库内置 `.github/workflows/ci.yml` 提供两个 job：

- **`ci`**：使用 `postgres:16-alpine` service 容器跑 `cargo build` / `cargo test --workspace` / 发布构建 + 登录与任务流水线 HTTP 冒烟；
- **`handoff`**：配置了 `secrets.RUOYI_PG_DSN` 时，每轮向远程库写入一条「接棒探针」任务，并断言探针总数比上一轮多（直接证明跨轮次数据不丢失）；未配置该 Secret 时自动跳过。

说明：登录会话与验证码保存在进程内存中，每轮 Action 重新登录即可；`data/` 只放上传文件与任务 transcript，是可丢弃的本地产物（需要跨轮保留时可自行上传对象存储）。数据库连接层带**自动重连**（远程库空闲断连后下一次操作自动恢复）与**连接失败重试**。

### 3.1 若依风格登录流程

```bash
# 1) 获取验证码（uuid + base64 SVG，SVG 的 <text> 内含 4 位验证码）
curl -s http://127.0.0.1:8080/captchaImage

# 2) 登录（验证码 5 分钟内有效；本地调试可用 --no-captcha 跳过）
curl -s -X POST http://127.0.0.1:8080/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin123","code":"<4位验证码>","uuid":"<captchaImage 返回的 uuid>"}'
# → {"msg":"操作成功","code":200,"token":"eyJhbGciOiJIUzUxMiJ9..."}

# 3) 携带 Authorization: Bearer <token> 调用后续接口
curl -s http://127.0.0.1:8080/getInfo      -H "Authorization: Bearer $TOKEN"
curl -s http://127.0.0.1:8080/getRouters   -H "Authorization: Bearer $TOKEN"
curl -s "http://127.0.0.1:8080/system/user/list?pageNum=1&pageSize=10" -H "Authorization: Bearer $TOKEN"
```

### 3.2 前后端分离部署：Cloudflare Workers 前端 + GitHub Actions 后端 + Cloudflare Tunnel

```
浏览器
  │  https://ruoyi-console.<subdomain>.workers.dev
  ▼
Cloudflare Workers（frontend/：public/ 静态资源 + src/worker.js）
  ├── /            静态资源（若依风格控制台 SPA，原生 ES Module 无构建）
  └── /api/*       Worker 反向代理（去掉 /api 前缀，透传 Authorization 与流式响应）
                      │
                      ▼
        Cloudflare Tunnel（Public Hostname，例如 https://ruoyi-api.example.com）
                      │  cloudflared 与后端运行在同一个 GitHub Actions runner
                      ▼
        GitHub Actions：ruoyi serve --addr 127.0.0.1:8080
                      │
                      ▼
        外部 PostgreSQL（业务数据 + sys_session 登录会话，跨接棒持久化）
```

**后端（GitHub Actions + Tunnel）**：`.github/workflows/backend-tunnel.yml`

1. 仓库 **Settings → Secrets and variables → Actions** 配置：
   - `RUOYI_PG_DSN`：远程 PostgreSQL 连接串（必须，跨接棒持久化）；
   - `CLOUDFLARE_TUNNEL_TOKEN`：Cloudflare Zero Trust → Networks → Tunnels 中该 Tunnel 的 Token（必须）；
   - `RUOYI_JWT_SECRET`：JWT 签名密钥（可选，建议配置）；
   - Variables `RUOYI_CORS_ORIGINS`（可选，默认 `*`）。
2. 在 Cloudflare Zero Trust → Networks → Tunnels → 你的 Tunnel → **Public Hostname** 添加例如 `ruoyi-api.example.com`，服务指向 `http://127.0.0.1:8080`。
3. 手动触发（或按 cron）运行 `Backend + Cloudflare Tunnel` workflow：构建 release → `ruoyi migrate`（幂等）→ 启动 `ruoyi serve`（127.0.0.1:8080）→ 启动 `cloudflared tunnel run --token ...` → 保活期间每 30 秒健康检查。GitHub 单 job 上限 6 小时，`keepalive_minutes` 建议 ≤ 350；job 结束后后端下线，下一轮 Action 重新拉起后数据与登录会话都在远程 PostgreSQL。

**前端（Cloudflare Workers）**：`frontend/`

1. 修改 `frontend/wrangler.toml` 的 `[vars] BACKEND_ORIGIN` 为上一步的 Tunnel Public Hostname（如 `https://ruoyi-api.example.com`），也可部署后在 Cloudflare Dashboard → Worker → Settings → Variables 覆盖。
2. 部署：

```bash
cd frontend
npx wrangler login
npx wrangler deploy        # 静态资源（public/）+ Worker（src/worker.js）
```

3. 打开 `https://ruoyi-console.<subdomain>.workers.dev`，默认账号 `admin / admin123`（验证码由后端下发，前端自动展示）。

**Worker 代理行为（`frontend/src/worker.js`）**

- `/api/*` → `fetch(BACKEND_ORIGIN + 去掉 /api 的路径 + 查询串)`，透传方法、`Authorization`、请求体与响应流（含报告/漏洞详情 Markdown 下载），自动去除 hop-by-hop 头与 `content-encoding/content-length`；
- 后端 Action 未运行 / Tunnel 断开时返回 `{code:502,msg:"后端不可达…"}`，未配置 `BACKEND_ORIGIN` 返回 503 JSON，前端会给出明确提示；
- 其余路径交给 Workers Static Assets（`public/`），`/healthz` 返回 Worker 自身状态；
- 浏览器只访问 Worker 同源域名，无跨域预检；后端仍支持 `RUOYI_CORS_ORIGINS` 白名单，方便前端直连 Tunnel 域名或本地调试。

**本地联调（无需 wrangler）**

```bash
# 终端 1：后端
export DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/ruoyi?sslmode=disable"
cargo run -p ruoyi-cli -- serve --no-captcha

# 终端 2：前端 dev server（静态资源 + /api 代理，行为与 Worker 一致）
cd frontend
BACKEND_ORIGIN=http://127.0.0.1:8080 node dev-server.mjs   # http://127.0.0.1:8787

# 可选：Node 直接加载 src/worker.js 做冒烟（登录/任务运行/中文详情/报告导出/502/503）
BACKEND_ORIGIN=http://127.0.0.1:8080 node smoke.mjs
```

**后端为分离架构做的适配**

- 登录会话从进程内存迁移到 PostgreSQL `sys_session` 表：后端 Action 重启/接棒后旧 token 仍有效，前端无需重新登录；在线用户/强退/退出登录在多实例间共享。
- `client_ip` 优先读取 `CF-Connecting-IP` → `X-Forwarded-For` → `X-Real-IP`；上传文件 URL 遵循 `X-Forwarded-Proto`（Tunnel 终结 TLS 后后端本地仍是 http，返回的 URL 仍是 `https://...`）或 `RUOYI_PUBLIC_BASE_URL`。
- CORS 支持 `*` 或来源白名单，并暴露 `Content-Disposition` 供前端读取导出文件名。
- 验证码仍在进程内存（5 分钟一次性消费），后端重启后刷新验证码即可。

### 3.2 一键运行渗透任务（Harness + BabelTele + 中文报告）

```bash
# 新建任务
curl -s -X POST http://127.0.0.1:8080/business/task -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"taskName":"API 越权测试","target":"http://127.0.0.1:8080","goal":"验证 /api/users 水平越权并登记证据","mode":"mock"}'

# 运行任务（mode=mock 使用确定性 Mock 模型与 Mock bash；mode=llm 走激活的 OpenAI 兼容通道 + 真实 bash）
curl -s -X POST http://127.0.0.1:8080/business/task/2/run -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"tier":"BT-L2"}'

# 查看结果：任务详情 / 漏洞详情（中文）/ 报告导出 / BabelTele 消息 / Harness 证书
curl -s http://127.0.0.1:8080/business/task/2                  -H "Authorization: Bearer $TOKEN"
curl -s http://127.0.0.1:8080/business/finding/3/detail        -H "Authorization: Bearer $TOKEN"
curl -s http://127.0.0.1:8080/business/report/export/2 -o report.md -H "Authorization: Bearer $TOKEN"
curl -s "http://127.0.0.1:8080/business/babel/messages?taskId=2" -H "Authorization: Bearer $TOKEN"
curl -s http://127.0.0.1:8080/business/harness/graph           -H "Authorization: Bearer $TOKEN"
```

---

## 4. API 概览（若依风格）

统一响应：`{"msg": "...", "code": 200, "data": ...}`；分页：`{"total": N, "rows": [...], "code": 200, "msg": "查询成功"}`；认证：`Authorization: Bearer <token>`；权限标识：`system:user:add`、`business:task:run` 等（管理员 `*:*:*` 放行，支持 `*` 通配）。业务错误按若依习惯返回 HTTP 200 + 业务 `code`（400 参数错误 / 401 未登录 / 403 无权限 / 404 不存在 / 500 异常 / 601 警告）。

| 模块 | 路径前缀 | 说明 |
|------|----------|------|
| 登录认证 | `/captchaImage` `/login` `/logout` `/getInfo` `/getRouters` | 验证码、JWT(HS512)、会话存储、动态路由树 |
| 用户管理 | `/system/user` | 列表/详情/增删改/改状态/重置密码/个人资料/改密/头像/导入导出 |
| 角色管理 | `/system/role` | CRUD、改状态、数据权限 `dataScope`、`optionselect`、导出 |
| 菜单管理 | `/system/menu` | CRUD、`treeSelect`、`roleMenuTreeselect/{roleId}` |
| 部门管理 | `/system/dept` | CRUD、`treeSelect`、`roleDeptTreeselect/{roleId}` |
| 岗位管理 | `/system/post` | CRUD、`optionselect`、导出 |
| 字典管理 | `/system/dict/type` `/system/dict/data` | CRUD、`optionselect`、按类型查数据、刷新缓存、导出 |
| 参数管理 | `/system/config` | CRUD、`configKey/{key}`、刷新缓存、导出 |
| 通知公告 | `/system/notice` | CRUD |
| 操作日志 | `/monitor/operlog` | 列表/删除/清空/导出（中间件自动记录非 GET 请求） |
| 登录日志 | `/monitor/logininfor` | 列表/删除/清空/导出/解锁 |
| 在线用户 | `/monitor/online` | 列表/强退 |
| 定时任务 | `/monitor/job` | CRUD/改状态/立即执行/导出 |
| 系统监控 | `/monitor/server` `/monitor/cache/*` | 服务器信息、缓存名称/键/值/清理 |
| 代码生成 | `/tool/gen` | 列出数据库表/导入/预览（Rust 结构体 + api.ts + 菜单 SQL）/生成 |
| 文件工具 | `/common` | 单/多文件上传（multipart）、下载、资源下载 |
| **业务扩展** | `/business/*` | 见下表 |

业务扩展接口（`ruoyi-api.md` 第十八章规范）：

| 资源 | 路径 | 关键能力 |
|------|------|----------|
| 任务 | `/business/task` | CRUD、`/control` 启停、`/{id}/run` 运行流水线、`/{id}/report`、导出 |
| 目标 | `/business/goal` | 任务验收目标 CRUD |
| 意图 | `/business/intent` | 探索意图 CRUD（状态/停止原因/父子产出） |
| 资产 | `/business/asset` | CRUD、`/import` 批量导入（越界隔离 + 拦截阻断） |
| 漏洞 | `/business/finding` | CRUD、`/stats`、`/retest`、`/{id}/detail`（中文详情）、`/{id}/export` |
| 证据 | `/business/evidence` | 列表/新增（自动 SHA-256）/删除 |
| 范围 | `/business/scope` | CRUD、`/approve/{id}`、`/reject/{id}`、`/check`、`/violations/{taskId}` |
| 拦截规则 | `/business/intercept` | CRUD、`/changeStatus`、`/check`（command/http/asset 确定性匹配） |
| 智能体 | `/business/agent` | CRUD、`/prompt` 保存提示词 |
| LLM 通道 | `/business/llm/profile` | CRUD、`/active/{id}`（API Key 脱敏） |
| 会话 | `/business/conversation` | 会话 CRUD、`/{id}/messages`（按通道封缄 BabelTele 消息） |
| 报告 | `/business/report` | 列表、`/generate`（中文报告 + 豁免通道）、`/publish`、`/export/{id}` |
| Harness | `/business/harness` | `/graph`（EDG + FreeHand + BabelTele 配置）、`/runs`、`/run/{id}`、`/stats`、`/demo` |
| BabelTele | `/business/babel` | `/compile` `/decode` `/check` `/seal` `/audit` `/open` `/messages` `/stats` `/lexicon` |
| 仪表盘/Token | `/business/dashboard/overview` `/business/token/*` | 总览、用量、日汇总、汇总 |

---

## 5. 关键不变量（迁移自 Pojun）

- **范围控制**：授权谓词 `state='approved' AND source<>'auto'`；覆盖谓词 `state IN ('approved','coverage')`；Agent 申请的 `source=agent` 一律落 `pending`，运营者批准前 `scope/check` 返回 `false`；拒绝通配符、公共后缀（`com.cn` 等）与过宽网段（IPv4 前缀 < 16、IPv6 < 48）。越界资产自动隔离并记入 `biz_scope_violation`。
- **拦截规则**：`command` / `http` / `asset` 三类确定性通配匹配，动作优先级 `block > ask > log`；内置规则不可删除只能停用；命中 `block` 的资产不入库。
- **证据分级**：L1 接口有响应、L2 影响后端逻辑、L3 真实影响达成、L4 关键影响；`critical/high` 必须 ≥ L3，`L2` 最高 `medium`，`L1` 不可登记漏洞；漏洞指纹 = `asset|title|cwe` 的 SHA-256 前 16 位。
- **BabelTele 强制**：Agent 通道纯自然语言拒收；硬数据（URL/IP/路径/标识符/引号串/数字单位）在编译与审计两处逐字复核；报告与漏洞详情必须为中文自然语言（否则豁免通道拒收）。
- **FreeHand 红线**：只有 `bash` 一个工具；没有 plan mode / todo / 子 Agent 工具 / 自动压缩；模型编辑 transcript 文件后下一回合以模型版本为准。

---

## 5.1 扩展能力（对齐 Pojun 的核心功能补齐）

| 能力域 | 实现内容 | 关键接口 |
|--------|----------|----------|
| **自主任务引擎** | 后台 Planner → 逐意图 Worker（Harness + GDR/CCS）→ 目标闸门 → 中文报告；支持暂停/恢复/停止、超时预算、autopilot 补充验证、plan-review 计划审阅、意图取消/重跑、活动流水 | `POST /business/task/{id}/start` `/autopilot` `/engine/{pause,resume,stop}` `GET /business/task/{id}/engine` `/plan-review` `POST /business/intent/{id}/cancel` `/business/task/{id}/intents/rerun` |
| **原生 HTTP 工具 + cookie 会话** | Rust 内直接发请求（不经 bash），任务级 cookie jar 持久化于 PostgreSQL（跨接棒复用）；请求前强制范围 / 拦截 / Program Profile 校验，响应写入流量库 | `POST /business/tool/http` `/business/tool/http/login` |
| **流量记录与回放** | 请求/响应头、正文（截断 64KB）、SHA-256、耗时、会话、来源；支持主机聚合与重放 | `GET /business/traffic/list|hosts|{id}` `POST /business/traffic/{id}/replay` |
| **漏洞-流量绑定 / 复测 / 回归 / 谱系** | 漏洞绑定流量并出现在中文详情「绑定流量证据」；复测记录同步状态与证据等级；确定性回归检查；谱系含证据/流量/复测/意图/同指纹关联 | `GET|POST /business/finding/{id}/traffic` `/retests` `/regression` `/lineage` |
| **证据附件** | multipart 上传（单任务 200 个 / 50MB 配额）、下载、绑定漏洞、删除；文件存 `data/artifacts/<taskId>/` | `GET|POST /business/task/{id}/artifacts` `/business/artifact/{id}` `/download` |
| **三层拦截审批流** | 规则层 + 启发式安全裁判层（破坏性 block / 写操作 ask）+ 待审批队列；批准后凭 `approvalId` 一次性放行并消费票据 | `POST /business/intercept/evaluate` `GET /business/intercept/pending|history` `POST /business/intercept/pending/{id}/decide` |
| **凭据池 / 操作约束 / Program Profile / 公司范围** | 凭据 HMAC 密钥流加密存储（API 永远脱敏）、真实登录自检；约束注入 Planner 目标；Program Profile 拒绝/允许主机、dry-run、时间窗口硬校验；公司级范围审批 | `/business/credential/*` `/business/constraint/*` `/business/task/{id}/program-profile` `/business/company/*` |
| **DOCX 报告导出** | 轻量 OOXML（自研 stored ZIP + 段落/标题/表格/代码块），中文报告与漏洞详情均可导出 `.docx` | `GET /business/report/export/{id}?format=docx` `GET /business/finding/{id}/export?format=docx` |
| **LLM 通道池** | 多通道优先级 + 轮询 + 失败重试 + 连续 3 次失败熔断 60s + 配额 + 调用记录；Mock 通道离线可用 | `GET /business/llm/pool/status` `POST /business/llm/pool/reset|quota/refresh|test` `GET /business/llm/records` |
| **双图与可观测** | 探索图谱（意图/漏洞节点与 spawns/derives/yields 边）、资产覆盖矩阵、前沿（待执行意图 + 未测资产）、活动流水 | `GET /business/graph/exploration` `/business/task/{id}/coverage|frontier` `/business/activity/list` |
| **技能 / MCP / 自定义工具** | 35 个内置技能包（意图关键词路由 top3，按名称幂等补种）+ CRUD + 文件树读写/上传/使用统计/缺失检测；MCP 13 预设 + 服务 CRUD + 探测 + 刷新（tools/list）+ HTTP 工具真实调用（tools/call）；自定义工具 CRUD/测试 | `/business/skill/*` `/business/skills/*` `/business/mcp/*` `/business/mcp/{id}/{refresh,call}` `/business/custom-tool/*` |
| **通知 / 情报 / 知识库** | 6 类通知渠道（webhook/飞书/钉钉/企微/email/telegram）+ 最小发送间隔限流 + 投递记录/重试，任务完成自动派发；内置漏洞情报 + EPSS/PoC/nuclei 模板导入 + 同步水位/取消/探测/版本区间；知识库 CRUD/检索/统计/标签分面/检索日志 | `/business/notify/*` `/business/vulnintel/*` `/business/knowledge/*` |
| **任务模板 / 归档** | 5 个内置 Playbook（Web 全流程、内网域渗透、APP 逆向+API、纯侦察资产盘点、微信小程序）套用即预置阶段意图；任务归档/恢复/归档列表 | `/business/task-template/*` `POST /business/task/from-template` `/business/task/{id}/archive|restore` `/business/task/archives` |
| **认证与加固** | TOTP MFA（RFC 6238，登录两步校验）、会话吊销（全部/当前）、首次初始化 `/auth/init`、管理面 Host 白名单与路径前缀、若依 dataScope 行级数据权限（仅本人/本部门/全部） | `/business/mfa/*` `/mfa/verify` `/business/session/revoke-*` `/auth/status|init` |
| **质量自检** | 10 项确定性回归场景（范围/证据/拦截/BabelTele/Harness/目标闸门）一键运行 | `GET /business/eval/scenarios` `POST /business/eval/run` |
| **前端扩展页面** | 引擎与活动、流量与回放、审批队列、凭据与约束、任务模板、技能与 MCP、LLM 通道池、情报与知识库、评测自检；报告/漏洞支持 Word 导出 | `frontend/public/app.js` |

**P2 基础设施已完整移植**，详见下方 5.2 节。

## 5.2 P2 基础设施（已完整移植）

| 能力域 | 实现内容 | 关键接口 |
|--------|----------|----------|
| **代理池 / 订阅 / mihomo** | 代理 CRUD、批量导入、订阅拉取（纯文本 / base64 / host:port）、TCP/HTTP 检测、本机端口探测；按延迟优先选择启用代理，全部停用时原生 HTTP 工具 fail-closed（`egress_blocked`）；根据启用代理生成 mihomo/Clash `config.yaml`，检测/启动/停止内核 | `GET /business/proxypool/list` `POST|PUT /business/proxypool` `DELETE /business/proxypool/{ids}` `POST /business/proxypool/{bulk,check,detect-local,subscription/fetch}` `GET|POST /business/proxypool/mihomo/{status,config,install,start,stop,delays}` |
| **MITM 记录代理** | `rcgen` 动态签发 CA 与叶证书、`tokio-rustls` 拦截 CONNECT 解密 HTTPS，HTTP 正向代理；请求/响应解密后写入 `biz_traffic`（`source=mitm_http / mitm_https`），支持 CA 下载与叶证书缓存统计 | `POST /business/proxypool/mitm/{start,stop}` `GET /business/proxypool/mitm/status` `GET /business/tls/ca.pem` |
| **SSH 跳板出口 + 出口回执** | 跳板 CRUD、口令/密钥 `seal_secret` 加密存储且列表脱敏、TCP 探测、设为当前出口；任务首次查询出口时冻结写入 `biz_task_egress` 回执（代理/跳板/回执哈希） | `GET|POST /business/egress/ssh` `DELETE /business/egress/ssh/{id}` `POST /business/egress/ssh/{id}/{start,stop,use,test}` `GET /business/task/{id}/egress` |
| **listener 回连** | TCP 回连接收器（随机/指定端口）、记录对端地址/首包预览/字节数到 `biz_listener_session`，支持按名查询会话与停止 | `GET /business/listener/list` `POST /business/listener/start` `GET /business/listener/{name}/sessions` `POST /business/listener/{name}/stop` |
| **原生 C2（HTTP Beacon）** | C2 listener 与 token 管理、植入体会话注册需人工审批、命令任务需批准后由植入体轮询下发、输出回写；事件聚合视图 | `GET|POST /business/c2n/listeners` `DELETE /business/c2n/listeners/{id}` `POST /business/c2n/listeners/{id}/status` `GET /business/c2n/sessions` `POST /business/c2n/sessions/{id}/{decide,tasks}` `POST /business/c2n/tasks/{id}/action` `GET /business/c2n/events` 公开 `POST /c2/beacon/{token}` |
| **Payload Lab** | 5 个内置模板（bash/python Beacon、OAST、listener、webhook）参数渲染、SHA-256、静态风险扫描（明文口令/破坏性命令/超长），构建记录与下载 | `GET /business/payload-lab/templates|builds` `POST /business/payload-lab/{build,scan}` `GET /business/payload-lab/builds/{id}/download` |
| **OAST 带外回连** | 生成 token 与探针 URL，公开探针记录任意方法/路径/查询串/UA 命中，按 token 查询命中列表与计数 | `POST /business/oast/generate` `GET /business/oast/{list,hits}` 公开 `GET|POST /oast/{token}` `GET /oast/{token}/{*rest}` |
| **TLS / 证书管理** | 自签证书生成（x509 解析到期时间）、PEM 导入校验、ACME（DNS-01）订单与完成提交、证书列表、TLS 设置持久化、MITM CA 下载 | `GET /business/tls/status|certs|settings|ca.pem` `POST /business/tls/{selfsigned,import,acme,restart}` `POST /business/tls/acme/{id}/complete` `PUT /business/tls/settings` |
| **hostd / 宿主环境安装修复** | 14 类宿主工具探测、安装作业入队/批量/查询/取消、代理连通性检测、缺失工具一键修复作业；hostd 状态（内嵌 embedded / 特权 privileged） | `POST /business/hostenv/{install,install-batch,proxy-check}` `GET /business/hostenv/jobs/{id}` `POST /business/hostenv/jobs/{id}/cancel` `GET|POST /business/hostenv/fix` `GET /business/hostd/status` |
| **自更新** | semver 比较检查更新（`RUOYI_UPDATE_URL` 或 `?url=`）、下载更新包并记录历史（`RUOYI_UPDATE_EXEC=true` 时才替换当前二进制）、回滚、代理连通性测试 | `GET /business/update/check` `POST /business/update/{apply,rollback,proxy-test}` |
| **OpenTelemetry 遥测** | 请求计数/错误计数/延迟分位（p50/p95/p99）/按路径与状态统计；配置 `OTEL_EXPORTER_OTLP_ENDPOINT` 后每请求异步导出 OTLP/HTTP JSON span 到 `{endpoint}/v1/traces` | `GET /business/telemetry/metrics|status` |
| **漏洞情报外网同步** | 解析 CISA-KEV JSON、NVD CVE JSON、GHSA 格式并 upsert 到 `biz_vuln_intel`（严重等级、PoC 标记、来源） | `POST /business/vulnintel/sync` |
| **多语言 i18n** | 内嵌 5 语言（zh-CN / en-US / ja-JP / ko-KR / ru-RU）JSON 文案，按 `Accept-Language` 或 `?lang=` 返回 | `GET /i18n/locales` `GET /i18n/messages?lang=en-US` |
| **部署产物与前端** | 多阶段 `Dockerfile`、`docker-compose.yml`（PostgreSQL + ruoyi，自动 migrate）、`install.sh`（预编译二进制或 cargo 源码构建）；前端新增「代理池与出口」「回连与 C2」「证书 / 宿主 / 更新」三个页面 | `Dockerfile` `docker-compose.yml` `install.sh` `frontend/public/app.js` |

```bash
# Docker Compose 一键启动（PostgreSQL + ruoyi 后端，自动迁移与种子数据）
docker compose up -d --build

# 或使用安装脚本（预编译二进制，或本机 cargo 源码构建）
RUOYI_BINARY_URL=https://example.com/ruoyi-linux-x86_64 sh install.sh
# 源码目录直接执行（自动 cargo build --release -p ruoyi-cli）
sh install.sh
```

> P2 边界说明：mihomo 内核、系统级 `ssh` 客户端与宿主工具安装依赖运行环境实际具备对应程序（脚本以命令模板/探测方式对接）；自更新默认仅下载到 `data/updates` 并记录历史，替换二进制需显式开启 `RUOYI_UPDATE_EXEC=true`；ACME 订单按 DNS-01 流程返回挑战记录，验证完成后提交签发证书。

## 5.3 成熟平台补齐（对齐 Pojun 的「每天运行」能力）

在 P0/P1/P2 功能面之上，进一步补齐了「自主闭环、上下文经济、证据链、治理与运营」的深度能力：

| 能力域 | 补齐内容 | 关键接口 / 文件 |
|--------|----------|-----------------|
| **Agent 领域工具集** | 30+ 领域工具暴露给模型（不再只有 bash）：`http_request`/`session_login`/`insert_assets`/`record_fact`/`report_finding`/`graph_overview`/`add_intent`/`goal_status`/`update_goal`/`list_assets`/`get_findings`/`traffic_search`/`diff_responses`/`http_probe`/`poc_scaffold`/`search_vulns`/`get_poc`/`save_evidence`/`job_*`/`save_script`/`run_script`/`add_task_scope`/`remove_task_scope`/`js_audit`/`api_contract`/`miniapp_audit`/`search_tools`；统一范围/拦截/审批、写回守卫、不可信输出包裹、命令审计 | `crates/ruoyi-server/src/agent_tools.rs`、`crates/ruoyi-harness/src/runtime.rs`（`RunOptions::with_extra_tools`） |
| **事件驱动引擎** | 多轮循环：一轮意图完成后评估目标闸门，未达成则唤醒 Planner 追加意图（`max_rounds` 可配）；目标闸门按 `acceptance` criteria 判定，未达成不收官（诚实终态 `timeout` + `stopReason=goals_unmet`）；token/USD/分钟预算（80% 告警、100% 强制收尾）；峰谷时段自动暂停；启动恢复中断任务（`RUOYI_AUTO_RESUME=true` 自动续跑） | `crates/ruoyi-server/src/engine.rs` `POST /business/task/{id}/restart` |
| **上下文经济与双图** | Index ≤3000B / Summary ≤12000B / Raw 三视图（纪律字段约束与 hint 永不折叠）；持久化探索图节点（goal/intent/fact/finding/asset）与边（spawns/derived_from/yields/covers）及资产锚点；BM25 工具检索与 `RUOYI_TOOL_VISIBILITY_LIMIT` 工具裁剪 | `crates/ruoyi-server/src/context.rs` `GET /business/graph/overview?taskId=&view=` |
| **人工协作** | 主智能体对话（BabelTele 封缄 + 人类侧回复）、`@提及` 解析、会话置顶、实时纠偏 hint、全员广播、侧问、原地重启（保留上下文与已完成意图） | `POST /business/task/{id}/{chat,steer,broadcast,restart,side-question}` `POST /business/conversation/{id}/pin` |
| **证据链增强** | 四类流量证据角色（baseline/proof/verification/supporting）、绑定快照 sha256 版本化；回归回放断言优先级 `token > diff > status`（pass/fail/inconclusive/not_replayable），写方法需显式 `allowWrite=true`；对抗式自检；目标验收标准逐条判定 | `POST /business/finding/{id}/regression/replay` `/self-check` `POST /business/traffic/{id}/role` |
| **范围与写回守卫** | 范围自动审批三档（all/covered/off，默认 off 保持最小授权）+ 拼写变体/公共后缀/过宽网段防失控；写回锚点 own/foreign 守卫；Program Profile 新增 `rps` 令牌桶、`maxConcurrent` 并发槽位、`allowRace`、`X-Bug-Bounty` 头、`recheckRedirect` | `GET|PUT /business/scope/policy` `POST /business/task/{id}/scope/apply` `PUT /business/task/{id}/program-profile` |
| **拦截与反注入** | 内置规则扩充（deny/block 10+、judge 启发式、ask HTTP 写方法）；`<UNTRUSTED_TOOL_OUTPUT>` 外部输出隔离与提示注入警示 | `crates/ruoyi-domain/src/intercept.rs`、`crates/ruoyi-store/src/seed.rs` |
| **模型治理** | 通道角色路由（planner/worker/mainagent/judge/reporter）、模型定价表与调用成本统计、LLM 原始请求/响应记录（`?raw=1`）、配额/重试/熔断/轮询 | `PUT /business/llm/profile/{id}/role` `GET|PUT /business/llm/pricing` `GET /business/llm/records?raw=1` |
| **情报与专项审计** | 情报版本区间三态判定、同步水位、资产指纹→CVE 反查并挂任务 hint；`js_audit`（sourcemap + 密钥/接口）、`api_contract`（OpenAPI/Postman）、`miniapp_audit`（AppID/密钥/云环境/接口） | `POST /business/vulnintel/{sync,match-assets}` `GET /business/vulnintel/{sync-state,check-version}` |
| **运营与交付** | 命令审计（tool_use/tool_result 成对）、实时日志环形缓冲与轮询、诊断包 zip（脱敏）、流量保留清理（dry-run + 保护集）、任务批量创建/分类/标签/关系、峰谷调度、设置聚合页、92 项宿主工具目录、MCP 启动健康检查与 10 分钟失败冷却、WebShell 台账与审计、报告版本与一漏洞一 docx 批量 zip、`reset-password.sh` 与 CLI `reset-password` | `GET /business/audit/tools` `/logs/recent` `/diagnostics/export` `/hostenv/catalog` `/settings/all` `/report/{id}/{versions,docx-zip}` 等 |
| **前端扩展** | 新增 主智能体对话、命令审计、实时日志、工作空间、WebShell 台账、宿主工具库、情报同步与测绘、系统设置 8 个页面；任务页支持批量创建与原地重启；顶栏 5 语言切换（/i18n/messages 接入导航） | `frontend/public/app.js` |
| **内置资产** | 技能包 12 → 35（补齐 APK/二进制/AI/云 K8s/黑灰产/支付/国产 OA/Java 中间件/逆向验证等）；宿主工具目录 92 项 | `crates/ruoyi-domain/src/builtin.rs` |

> 环境能力说明：联网搜索、视觉分析、小程序解包、SSH 跳板隧道与 92 项宿主工具一样按环境/凭据/工具自动探测（见 5.4），可用即真实执行，缺失返回可操作提示。

## 5.4 环境能力探测与补全（对齐 Pojun hosttools / 宿主环境页）

参照 Pojun `hosttools` + `hostenv` 的设计：**能力不是硬编码“未实现”，而是先探测环境，可用则启用，缺失则给出安装/配置提示**。

| 能力 | 探测依据 | 可用时行为 | 缺失时 |
|------|----------|-----------|--------|
| **92 项宿主工具/协议库** | 按工具逐个探测：PATH 可执行文件、`path:/opt/...`、`dir:/opt/...`、`python:module`（60s 缓存）、Windows 扩展名变体 | 页面显示「可用 X/92 缺失 Y」、分类计数、每项用途；Agent 摘要注入「命令名: 用途」 | 显示安装方式/提示（apt/pip/GitHub Release/一键脚本），可按 `RUOYI_ALLOW_INSTALL=true` 生成修复作业 |
| **联网搜索 `web_search`** | 环境/系统配置：`DEEPSEEK_API_KEY`、`TAVILY_API_KEY`、`SERPER_API_KEY`、`BRAVE_API_KEY`，或 `biz.search.provider/url/api_key`（DeepSeek 可回退官方 LLM 通道） | 按后端真实发起搜索并归一化结果（Agent 工具 + `POST /business/tool/web-search`） | 返回 `configured:false` + 配置提示（不报错） |
| **视觉分析 `vision_analyze`** | LLM 通道 `role=vision`、`biz.llm.vision.profile_id`、模型名视觉特征（gpt-4o/claude-3/gemini/qwen-vl/glm-4v…）或 `RUOYI_VISION_*` | 读取任务目录内图片（magic 判定/≤5MB/≤4 张，防目录穿越）或 URL/data URL，按 OpenAI 多模态消息真实调用视觉模型并记录调用/成本（`POST /business/tool/vision`） | 返回 `configured:false` + 配置提示 |
| **小程序解包 `miniapp_unpack`** | `bash` + `python3`（内置 Pojun 的 `miniapp_unpack.sh` / `wxapkg_safe.py` / `quality_gate.py`）；可选 `wedecode`/`unveilr`/`killwxapkg` | wxapkg/zip 安全解包、V1MMWX（PBKDF2+AES-256-CBC+XOR）解密、质量门禁、sourcemap/密钥/接口/云环境审计，并把 AppID/接口自动登记为资产（`POST /business/miniapp/unpack` + Agent 工具） | 无 bash/python3 时自动回退纯 Rust 明文 wxapkg 解析（拒绝 `../`、盘符、UNC、保留名）；加密包返回提示 |
| **SSH 跳板隧道** | `ssh` 客户端 + `sshpass`（密码认证）或密钥认证 | 启动 `socks5`（本地 SOCKS5 并自动加入代理池）或 `reverse`（反向端口转发）隧道，支持列表/停止；listener `ssh` 模式解析跳板回连地址（`/business/egress/ssh/{id}/tunnel/start|stop`、`/business/egress/tunnels`） | 返回 `configured:false` + 安装提示（`apt install openssh-client sshpass`） |

宿主环境页（`frontend/public/app.js` 的「宿主环境」）按 Pojun 风格展示：宿主助手横幅（内嵌 / 未安装 `ruoyi-hostd`）、可用/缺失统计、能力卡片、按 12 个攻击面分类的工具表（工具 / 用途 / 状态 / 安装方式与提示）。

## 5.5 P0 WebUI 重构与工作台（保持 Workers + Actions 架构）

前端从“卡片+表格+弹窗”的单页工具升级为可日常使用的控制台（仍为原生 ES Module，无构建步骤，部署在 Cloudflare Workers 静态资源 + `/api` 同源代理）：

- **外壳与体验**：浅色/暗色主题（localStorage 持久化、首屏无闪烁）、可折叠侧边栏、侧边栏实时计数徽标（运行中任务/高危漏洞/待审批/引擎数）、顶栏全局搜索（Ctrl+K，跨任务/漏洞/资产/会话/报告）、更新徽标、5 语言切换、用户菜单（个人资料/修改密码/MFA 与恢复码/吊销会话/退出）、响应式移动端布局、登录页初始化引导（`/auth/status` → `/auth/init`）与 MFA 两步登录（TOTP 或一次性恢复码）。
- **任务工作台**（`#/workbench?task=ID`）：头部状态/进度/引擎阶段/轮次/预算/LLM 绑定 + 启动/autopilot/暂停/恢复/停止/原地重启/归档/删除 + 实时纠偏与广播；9 个 Tab：
  - **概览**：统计卡、验收目标 criteria CRUD、操作约束 CRUD、意图列表（发指令/重跑/取消/批量重跑 blocked）、实时活动流水、任务配置与出口回执；
  - **资产与范围**：范围 CRUD/审批/删除、资产 CRUD、越界记录、隔离区移出；
  - **漏洞**：任务漏洞详情/深化验证/导出全部 Word zip、证据列表；
  - **流量**：任务流量列表/查看/导出；
  - **覆盖图**：资产×意图×漏洞 SVG 图谱 + 覆盖矩阵；
  - **拦截与审批**：内置+任务级规则 CRUD/启停、待审批队列批准/拒绝；
  - **报告**：生成报告、Markdown/Word/一漏洞一 docx zip/版本查看；
  - **对话**：嵌入流式主智能体对话 + 侧问；
  - **设置**：Program Profile（allowed/denied/rps/并发/时间窗/dry-run/X-Bug-Bounty）、任务级 LLM 绑定与解析、任务元数据。
- **对话工作台**（`#/chat`）：会话侧栏（搜索/新建/置顶/删除/批量删除）、消息线程 Markdown 渲染、SSE 流式回复（fetch 流式解析 `meta/delta/done`）、停止生成、@提及候选（Agent/技能/特殊）、附件上传与内联链接、实时纠偏/全员广播/侧问。
- **漏洞工作台**：列表/去重分组（按指纹/标题/CWE）切换、关键词过滤、资产树、Word zip 导出；漏洞详情弹窗多 Tab（中文详情、流量证据绑定/角色/快照版本、复测登记、回归检查/回放只读/允许写回放/对抗式自检、谱系 JSON），支持深化验证与单漏洞 Markdown/Word 导出。
- **资产工作台**：统计卡（总数/活跃/隔离/在范围/唯一主机/协议/来源）、资产 DSL 搜索（`domain~x AND port>=80`、`status=active` 等，支持紧凑写法与 AND/OR）、快速筛选 chips、新增/删除、资产树、CSV 导出。
- **流量工作台**：左侧列表 + 右侧分栏请求/响应查看器（头表 + 格式化 Body + 原文 JSON）、筛选（任务/主机/状态/方法/关键词）、重放、证据角色、请求/响应 blob 下载、删除、清空任务流量、导出 JSON、保留清理 dry-run 与清理作业重试。
- **可编辑系统设置**（`#/settings`）：安全加固（Host 白名单即时生效、路径前缀需重启、验证码）、范围自动审批、联网搜索（DeepSeek/Tavily/Serper/Brave/通用网关 + 测试搜索）、视觉模型、流量保留与清理作业、峰谷调度、LLM 通道角色/模型定价、环境能力与宿主助手、诊断包/检查更新。
- **新增 P0 后端接口**（`routes/workbench.rs` + `routes/chat.rs`）：任务聚合工作台、批量控制、任务级拦截规则/资产/范围/审批/隔离区/目标/约束/意图消息/LLM 绑定、覆盖图、漏洞分组/深入/活跃复测/资产树/导出 zip、资产 DSL 搜索/统计、流量 exchange/blob/清理/导出/清理作业、可编辑设置与安全加固（运行期设置快照即时覆盖 Host 白名单）、MFA 恢复码生成与验证、会话列表/编辑/批量删除/消息详情/附件上传/提及候选、SSE 流式对话与停止、全局搜索/侧边栏状态/活跃任务/统计。

## 5.6 P1/P2 深化（Agent 配置化 / 技能文件 / MCP 调用 / SSE / 情报运营 / 红队台账）

- **Agent 配置工作台**（`#/agents`）：按 Agent 切换；运行配置（`maxTurns`/`runSeconds`/`webSearch`/`interactiveShell`/`llmProfileId`/模型/BabelTele 档位/wrapup/`promptVariables`）；提示词在线编辑、版本历史（`biz_agent_prompt_version`）、变量渲染预览（标出未解析变量）、重置默认；触发器 CRUD（`on_start/on_complete/on_finding/manual/schedule`，条件关键词 AND/`!` 排除，动作模板变量渲染，命中写入任务 hint，支持手动对任务触发）；工具/技能/MCP 可见性勾选（`enabled_tools/enabled_skills/enabled_mcp`）；LLM 路由与通道级覆盖（`biz_agent_llm_override` 的 effort/prompt）。引擎启动/目标闸门/写入漏洞时自动评估触发器，Planner/Worker/MainAgent 提示词统一经 `agent_prompt_for` 渲染。
- **技能与 MCP**（`#/skills`）：技能文件树懒物化到 `data/skills/<name>/`，支持目录创建、文件读写删（路径穿越拒绝）、`.zip`（stored）/单文件 multipart 上传与 JSON 多文件上传、元数据编辑、使用统计（`biz_skill_usage`）、Agent 引用但缺失技能检测；MCP 刷新（`tools/list`，更新状态/工具数/延迟/冷却）与真实调用（`tools/call`，HTTP 传输带自定义 headers，stdio 返回可操作提示）。
- **SSE 流式**（`#/logs`、`#/engine`）：服务日志环形缓冲 SSE（`since` 增量 + keepalive）与任务活动流 SSE；日志页支持服务日志/任务活动切换、暂停、清屏；引擎页实时追加活动流水（按 seq 去重）。
- **漏洞情报运营**（`#/intel`、`#/sync`）：状态总览（CVE/KEV/GHSA/PoC/EPSS 评分/nuclei 模板数）、运行期配置（启用、NVD Key、GitHub Token、代理、PoC/EPSS 开关、回填天数、最长运行分钟）、取消同步信号、连通性探测、EPSS 导入（CSV/JSON URL 或 entries）、PoC 情报导入、nuclei 模板目录同步入库；知识库统计（来源分布、标签分面、检索次数与最近检索日志）。
- **通知与报告**：Telegram Bot 渠道（botToken/chatId/apiBase）与渠道 `min_interval_s` 限流（未到间隔入队 `queued`）；报告在线编辑（标题/内容/风险等级/状态）并生成新版本，版本历史可查看。
- **资源与 GC**（`#/settings`）：CPU/推荐 workers/运行中引擎/数据目录大小/运行时长，运行期调整 `biz.resource.*`（workers/并发上限/开关）与按 CPU 自动调优；GC dry-run 预览与真实清理（过期活动/LLM 调用/清理日志，并写 `biz_cleanup_log`）。
- **红队台账**（`#/redteam`、`#/webshells`、`#/proxy`）：C2 listener 启动/停用、按监听器生成 bash/python/powershell/http Payload（beaconUrl 支持 manual 回调与 ssh 跳板描述）、植入体会话/任务审批与取消；WebShell 台账单条/批量连通性探测、受审计命令交互（POST/GET + 参数名，写 `biz_webshell_audit` 与任务活动）、幂等登记为任务资产（`service=webshell`）、审计时间线；出口状态总览（当前出口、代理池生效项、活跃 SSH 隧道、listener 数、SSH 能力）。

## 5.7 P0 接线与 P1/P2 深化（4 类缺口收口）

- **P0 接线（让已建能力真正生效）**：
  - Agent 可见性：`enabled_tools` 非空时只向该 Agent 注入勾选工具（过滤为空回退全量）；`enabled_skills` 把技能摘要注入提示词并写入 `biz_skill_usage`；`enabled_mcp` 注入 MCP 服务/工具清单并追加 `mcp_call` 工具（HTTP 与 stdio 子进程 JSON-RPC 均支持）。
  - 资源并发：`biz.resource.concurrency_enabled/workers/concurrency_limit` 生效——全局任务并发上限 + FIFO 引擎队列（`/business/task/{id}/start` 返回 `status=queued`，任务结束或调度 tick 自动拉起），单任务 HTTP 并发同时受 `concurrency_limit` 约束；`/business/resource` 与 `/business/scheduler/status` 暴露队列/内存/cgroup/负载信息。
  - 后台调度循环（`scheduler.rs`，`RUOYI_SCHEDULER_INTERVAL_SECS` 默认 20s）：引擎队列 drain、通知队列重试、`schedule` 定时触发器（`every:60`/`30s`/`5m`/`1h` + `last_fired_at`）、自动 GC（`biz.auto_gc.enabled/days`）、流量保留自动清理、资产 DNS 补全、内置情报定时刷新（`biz.vulnintel.auto_sync_minutes`）。
  - 通知 `queued` 自动重试：遵守渠道 `min_interval_s` 与单条退避（30s×次数），最多 5 次，`attempts/last_attempt_at` 落库。
- **P1 红队与模型韧性（对齐 Pojun）**：
  - `honeyguard`：Bash 执行前静态检测 `curl|bash`、`base64 -d|sh`、`/dev/tcp`、`nc -e`、`pickle.loads`、未安全加载的 `yaml.load`、目标来源 pip/npm、`git clone/checkout` 外部程序面、隔离区执行等；`biz.honeyguard.mode=audit/ask/block`，git 命令自动附加消毒环境变量（`GIT_CONFIG_NOSYSTEM/GLOBAL` 等）。
  - `opsec`：执行器层对 sqlmap/nuclei/ffuf/dirsearch/gobuster/nikto/dalfox/feroxbuster/wpscan/wfuzz/httpx/arjun 自动补齐统一浏览器 UA（已有 UA 不覆盖，可配 `biz.opsec.user_agent`）。
  - `llmguard`：模型回复以拒绝语开头且无工具调用时，追加「授权与产出说明 / 继续输出技术内容」重试最多 2 次并记录 `llmguard_retry` 活动。
  - `enrich`：资产 DNS 自动补全（`POST /business/asset/enrich` 或调度 tick，对缺 IP 的域名资产解析并写回）。
  - `docpreview`：`GET /business/artifact/{id}/preview` — 图片直接返回；PDF/Office 经 LibreOffice → PDF → pdftoppm 渲染首页 PNG；缺工具返回 `configured=false` 与安装提示。
  - `resource`：`/business/resource` 增加 `/proc/meminfo`、cgroup v2 内存上限/用量、loadavg（非 Linux 返回 0 并注明）。
  - `egress-guard`：移植为可选部署模板（`docker-compose.egress-guard.yml` + `deploy/egress-guard/`，Linux + Docker 下提供网络层出站白名单）。
- **P2 运行形态与平台化**：
  - PostgreSQL 访问层升级为小型连接池（默认 4 个专用工作线程，`RUOYI_DB_POOL_SIZE` 1..16 可调，轮询投递）；任务租约 `lease_owner` + `heartbeat_at` 心跳，恢复逻辑不抢占其他实例持有的新鲜任务。
  - API Token（`rypat_...`）：`/business/api-token/{list,create,revoke}`，sha256 存储、前缀展示、有效期/吊销、`last_used_at`；认证中间件支持 `Authorization: Bearer rypat_...`。
  - 配置变更 diff 审计：`set_runtime_setting` / `set_config` 写入 `biz_config_audit`（旧值/新值/操作人），`GET /business/config/audit` 查询，设置页展示最近 20 条。
  - LLM 成本报表：`GET /business/llm/cost-report?days=7`（totals/byDay/byModel/byRole/byTask），LLM 页展示。
  - 系统管理页交互补全：用户（新增/编辑/重置密码/启停/删除）、角色（CRUD/启停）、字典（类型 + 数据 CRUD）、参数（CRUD）、公告（CRUD/查看）；知识库编辑/删除、报告版本恢复为草稿、触发器编辑表单、资产页 DNS 补全按钮、设置页安全防线与自动化配置。
  - 修复 P0 遗留：重复的 `views.assets` 定义与错位绑定到资产页的设置事件已修正。
- **测试**：新增 `tests/wiring.rs`（3 项）覆盖上述接线与 P1/P2 能力；全量 79 项测试通过（`CARGO_INCREMENTAL=0 cargo test --workspace --locked`）。

## 5.8 P0 加固与 P1/P2 深化（第二轮：补齐上线与平台化缺口）

### P0 上线必补
- **调度选主**：`biz_scheduler_leader` 租约（45s TTL，PG `ON CONFLICT` 抢占/续期）；队列 drain / 租约续期 / 日志落库每实例幂等执行，定时触发器 / 通知重试 / GC / 保留清理 / 资产补全 / 情报同步仅调度主节点执行；`schedule` 触发器 `last_fired_at` 使用 CAS 更新避免并发重复触发。
- **任务内并行**：引擎按 `biz.resource.worker_concurrency`（默认 3，1..16）并行执行多个意图（`buffer_unordered`），每个意图独立 transcript（`intent-{id}.transcript.json`）与检查点（`biz_intent_checkpoint`）；实例异常退出/任务暂停后已认领意图回退 `pending`，Harness 以 `resume=true` 从上次回合续跑（不覆盖历史消息）；租约续期与丢失检测（`scheduler::lease_renew_once`）发现租约被其他实例接管会停止本地引擎。
- **持久化日志**：`LogRing` 增加待落库缓冲，调度 tick 批量写入 `biz_app_log`（保留内存环供 SSE/轮询）；新增 `GET /monitor/logs/list?level=&limit=`，设置页展示最近 30 条。
- **对象存储（S3/MinIO 兼容）**：`storage.rs` 基于 AWS SigV4（hmac/sha2/hex，无重型 SDK）实现 PUT/GET/DELETE；配置 `RUOYI_S3_*` 后附件上传同步写 S3、下载/预览/聊天附件优先读 S3 并回退本地、删除附件同步删对象；`GET /business/storage/status` 查看模式。
- **登录防护与口令策略**：单 IP 5 分钟 30 次限速；单账号连续失败 5 次锁定 15 分钟（`sys_login_lock`，成功登录清零）；口令策略 8-64 位且同时含字母与数字（用户新增/重置密码/修改密码统一校验）；PBKDF2 迭代提升至 100,000。
- **敏感配置静态加密与脱敏**：AES-256-GCM（`secret.rs`，密钥 `RUOYI_SECRET_KEY`，缺省回退 `SHA-256(jwt_secret)`）；运行期设置敏感键（api_key/secret/token/password 等）、LLM 通道 `api_key`、通知渠道配置敏感字段（如 botToken/password）落库加密；设置/通道/LLM 列表返回脱敏值（`******` + 末 4 位），脱敏占位符回传不覆盖原值；系统参数 CRUD 对敏感键同样加密并脱敏返回。
- **统一操作审计**：`biz_audit_log` + `audit.rs`（自动脱敏 detail），覆盖登录成功/失败/登出、用户/角色/字典/参数/公告 CRUD、重置密码、状态修改、API Token 创建/吊销、LLM 通道增改、任务删除/优先级、报告导出/docx-zip、通知渠道、设置更新、复测、终端打开、外部账号自动开通；`GET /monitor/audit/list?action=&actor=&limit=`，设置页展示。

### P1 企业认证 / 模型韧性 / 交付深度
- **企业认证（`enterprise_auth.rs`）**：`GET /auth/providers` 探测；`POST /auth/ldap/login`（ldap3：服务账号搜索 DN → 用户凭据绑定验证 → 自动开通本地账号并授予 common 角色）；`GET /auth/oidc/login` + `GET /auth/oidc/callback`（discovery 缓存、state 防 CSRF/一次性、授权码换 token、userinfo 或 id_token 载荷取用户名、自动开通、302 回前端 `?oidc_token=` 或 `?format=json`）。登录页按 `/auth/providers` 显示 OIDC / LDAP 入口，启动时消费 `oidc_token`。
- **数据权限下探**：`task_scope_creators` / `ensure_task_visible` 统一校验任务详情、任务控制、终端等接口（越权返回 403）。
- **LLM 流式与预算硬闸**：`ModelProvider::complete_stream` 默认实现 + OpenAI 兼容 SSE 增量解析（`stream_options.include_usage`）；`POST /business/llm/chat/stream` 输出 SSE（`data: {"delta":...}`、`event: usage`、`event: error`），无真实通道时 Mock 分片；`biz.llm.daily_budget_usd` 每日预算硬限制（`complete_with_pool` 与流式共用 `ensure_llm_budget`，超限 429 / error 事件）；LLM 页新增流式对话测试卡片。
- **知识库全文检索**：`GET /business/knowledge/search?q=` 混合打分（标题 3 / 标签 2 / 正文 1 / tsvector simple 命中 2）+ GIN 表达式索引 + 检索日志；情报页新增检索框。
- **报告 HTML/PDF 与版本 diff**：`ruoyi_domain::markdown_to_html`（标题/段落/列表/引用/代码块/行内粗体与代码）；`GET /business/report/export/{id}?format=html` 直出独立 HTML；`format=pdf` 走 Chromium/Chrome/wkhtmltopdf 渲染，未安装时返回 `configured:false` 与提示；`GET /business/report/{id}/versions/diff?from=&to=current|版本号` 行级 LCS diff（stats + lines）；报告页新增 HTML/PDF 按钮与“对比当前”视图。
- **前端模块化与检查**：系统管理视图（用户/角色/字典/参数/公告）拆为 `public/views-admin.js` ES Module（`registerAdminViews` 注入）；`npm run check` 覆盖 worker/app/views-admin/dev-server/smoke；CI 增加 `npm run check`、`rustsec/audit-check` 依赖审计、Worker 冒烟 E2E（真实后端）及 `/readyz`、`/metrics` 校验；`smoke.mjs` 扩展覆盖 readyz/metrics/auth providers/audit/knowledge search/storage。

### P2 协议与运维闭环
- **MCP 传输扩展**：新增 `sse`（GET 事件流等待 `endpoint` → POST JSON-RPC → 从流读同 id 响应）与 `streamable-http`（POST 同时接受 JSON / SSE 响应）传输；统一超时（`RUOYI_MCP_TIMEOUT_SECS`，默认 20s，超时取消等待并返回明确错误）；stdio 成功路径测试（Node mock MCP server）。
- **cron 触发器与任务优先级**：`schedule` 触发器支持 5 段 cron（`cron:0 9 * * 1-5`，同分钟仅触发一次）与既有 `every:N` 间隔；`PUT /business/task/{task_id}/priority`（0-100），引擎等待队列按优先级降序 + FIFO 排序；任务列表新增“优先级”按钮。
- **SMTP 邮件通知**：`kind=email` 渠道使用 lettre（tokio + rustls）直连 SMTP（`smtpHost/smtpPort/from/to/username/password/tls`；`tls=false` 用于内网/测试），替代原 webhook 占位。
- **漏洞自动复测**：`POST /business/finding/{id}/auto-retest` 回放最近绑定流量并比对状态码（`verified/unverified/no_traffic/error`），写入既有 `biz_finding_retest`；`GET .../auto-retests` 查询历史；漏洞详情新增“自动复测”按钮。
- **WebSocket 行模式终端**：`GET /business/task/{task_id}/terminal/ws?token=`（query token 鉴权 + 任务数据权限校验），在任务隔离目录启动 `cmd.exe`/`/bin/sh`，双向转发 stdout/stderr 与输入行（非 PTY，不支持全屏交互程序）；工作空间页新增终端面板。
- **可观测性与告警**：`GET /metrics` Prometheus 文本指标（up/uptime/db_ok/requests/logins/engine_running/queue_length/tasks_running/notify_queued/llm_calls_today/llm_cost_today_usd/scheduler_leader/host_memory_used_ratio，可用 `RUOYI_METRICS_TOKEN` 保护）；`GET /readyz` 就绪探针（DB + 存储模式）；调度循环 `check_alerts` 在队列积压超 `biz.alert.queue_threshold` 或 DB 异常时写告警记录并派发通知（5 分钟节流）。
- **egress-guard 联动**：`deploy/egress-guard/sync_scope.sh` 从 `biz_scope`（approved/coverage）生成 `scope-domains/cidrs.txt` 并 SIGUSR1 热重载；新增 `docs/egress-guard-部署与运维.md`（部署、模式、校准、验证清单、已知限制）。
- **测试**：新增 `tests/hardening.rs`（3）、`tests/p1_enterprise.rs`（2）、`tests/p2_hardening.rs`（2）、storage/secret/html 单元测试；全量 **90 项**测试通过（`cargo test --workspace --locked`）。

## 5.9 对齐 Pojun 对比表：附件能力与 WebUI 交互补全

对照「功能差异 / WebUI 交互差异」两张对比表，逐项补齐：

### 功能差异
| 能力 | 实现 |
|---|---|
| 附件数量限制（后台可配置） | 设置项 `biz.artifact.max_count`（默认 200，0=不限制），上传/列表/配额提示实时读取；设置页「附件配额与文档预览」面板可改 |
| 附件容量限制（后台可配置） | 设置项 `biz.artifact.max_bytes`（默认 50 MiB，0=不限制），面板按 MB 输入自动换算字节；超限返回明确提示并提示调高设置/删除旧附件 |
| Office 文档预览（多页） | `GET /business/artifact/{id}/preview/meta` 返回页数/页 URL/状态；`/preview/page/{page}` 返回指定页 PNG；LibreOffice 隔离 `UserInstallation` profile 转 PDF + `pdftoppm -f 1 -l max_pages` 渲染多页（`biz.docpreview.max_pages` 默认 3，1-10），按文件 size/mtime 缓存 |
| PDF 文档预览（分页查看） | 同上，PDF 直接 `pdftoppm` 多页渲染；前端弹窗带上一页/下一页与「第 N / M 页」控件 |
| 结构化数据在线查看 | 新增 `artifact_data.rs` 与 `GET /business/artifact/{id}/data-preview`：JSON（含 `data/rows/list/result/records` 信封下钻）、JSONL/NDJSON、CSV、TSV、纯文本、`.gz` 自动解包、`.zip` 中央目录条目清单；表格列对齐/值裁剪/行数截断标记，前端独立数据查看器（表格 + 文本 + 元信息 + 下载原件） |
| 附件整包下载 | `GET /business/task/{task_id}/artifacts/export` 打包 zip：`artifacts/<name>`（同名自动 `-2` 去重）+ `manifest.json`（id/findingId/file/name/kind/mime/sizeBytes/sha256/createBy/createdAt）；工作台「证据附件」页「下载证据包（zip）」按钮 |
| 重新生成文档预览 | `POST /business/artifact/{id}/preview/regenerate` 清空缓存并强制重渲染，返回最新 meta 并写审计；预览弹窗「重新生成预览」按钮 |
| 消息发送方式设置 | 新增 `public/chat-prefs.js`：`enter`（Enter 发送 / Shift+Enter 换行）与 `ctrl-enter`（Ctrl/Cmd+Enter 发送 / Enter 换行）可选；对话输入区与设置页「界面偏好」均可切换，`localStorage` 持久化 |

### WebUI 交互差异
- **发送快捷键选择器**：对话输入区发送按钮旁下拉选择（Enter / Ctrl+Enter），设置页同步提供同一选择器。
- **跨页面发送偏好同步**：`localStorage` + `storage` 事件 + `BroadcastChannel` + 同页订阅者通知；聊天面板每次挂载/渲染自动应用最新偏好并更新占位提示，跨标签页/跨页面即时生效。
- **中文输入法防误发送**：`shouldSubmitOnKey` 检查 `isComposing` 与 `keyCode === 229`，输入框额外监听 `compositionstart/compositionend` 兜底；组合输入期间 Enter/Ctrl+Enter 一律不发送。
- **文档翻页控件**：文档预览弹窗提供「上一页 / 第 N / M 页 / 下一页」，页图通过鉴权 blob 加载。
- **结构化数据可视化查看器**：独立弹窗（类型/总行数/列数/大小/信封字段/内层文件名徽标 + 可滚动表格 + 截断提示 + 下载原件）。
- **附件一键打包下载按钮**：任务工作台新增「证据附件」Tab，含配额徽标、上传、单文件预览/数据查看/下载/删除、整包 zip 下载。
- **附件配额设置面板**：设置页新增「附件配额与文档预览」卡片（数量上限、容量上限 MB、预览最大页数，保存后立即生效）。
- **测试**：新增 `artifact_data` 单元测试（JSON/CSV/JSONL/ZIP/GZ 解析）、`tests/artifacts.rs`（配额可配置 + 整包 zip/manifest/去重、数据预览与预览分页/重新生成）、`frontend/tests/chat-prefs.test.mjs`（发送方式持久化/订阅/IME 防误发）；全量 **95 项** Rust 测试通过，前端 `npm run check && npm run test:unit` 通过。

## 5.10 缺陷表收口（前端工程化 / i18n / 质量门禁 / 发布验证 / 无障碍）

| 缺陷 | 处理结果 |
|---|---|
| 前端模块化（`app.js` 约 5178 行，占前端 81%） | `app.js` 降至约 2330 行（约占前端 JS 40%）；按域拆出 `views-admin.js`、`views-settings.js`、`views-chat.js`、`views-monitor.js`、`views-infra.js`、`views-traffic.js`、`views-agents.js`、`views-intel.js`、`views-findings.js`、`artifact-viewer.js`、`ui-utils.js`、`i18n.js`、`chat-prefs.js`，共享依赖通过 `ctx` 注入；`tests/modularity.test.mjs` 防止回退为单体 |
| 前端类型检查（仅语法检查） | 新增 `tsconfig.json`（`allowJs/checkJs/strict/noEmit`），`npm run typecheck` 使用 TypeScript 5.6 严格检查核心模块与 Worker；CI 中执行 `npm run check && npm run typecheck && npm test` |
| 自动化测试（前端仅 1 个单测文件） | 新增 `tests/ui-utils.test.mjs`、`i18n.test.mjs`、`artifact-viewer.test.mjs`、`modularity.test.mjs`、`a11y.test.mjs`（+ 重构 `chat-prefs.test.mjs`），共 6 个文件 18 个 node:test 用例；后端保持 95 项测试 |
| 国际化完整性（管理页面大量中文硬编码） | 5 种语言字典从 61 键扩充到 **263 键**（键集合一致性/非空由 `tests/i18n.test.mjs` 校验）；新增 `i18n.js`（`normalizeLang/lookup/uiKey/createTranslator/formatMessage`）与 `tf()` 占位符翻译；管理页面（用户/角色/字典/参数/公告）、系统监控页全部走 `t()/tf()`，设置页 78 处卡片标题/标签/按钮接入 `t()`；中文原文可用 `tr()`（gettext 风格 `ui:` 键）翻译 |
| 代码质量检查（CI 无 Clippy / fmt） | CI 增加 `cargo fmt --all -- --check` 与 `cargo clippy --workspace --all-targets --locked -- -D warnings`；工作区集中登记已评估的历史风格类 lint 放行项，新增代码必须零警告；`Cargo.toml` 增加 `[workspace.lints]`，全部构建通过 |
| 发布验证（无校验和 / macOS 安装验证） | 新增 `.github/workflows/release.yml`（tag 触发，Linux/macOS/Windows 矩阵构建、打包、`scripts/release-checksums.sh` 生成 SHA256SUMS、发布 Release 并附校验和）与 `macos-install-smoke.yml`（macOS-14 真机构建 → 校验和验证 → `install.sh` 从已验证 tarball 安装 → `ruoyi version/--help` 验证） |
| 无障碍适配（缺 ARIA / 减弱动画） | `index.html` 增加跳转链接、`role=status/aria-live` toast 区、noscript；`app.js` 增加 `role=dialog/aria-modal/aria-labelledby`、Esc 关闭与 Tab 焦点环绕、导航 `aria-current`、图标按钮 `aria-label`、`<main role=main tabindex=-1>`；`styles.css` 增加 `.skip-link`、`:focus-visible`、`@media (prefers-reduced-motion: reduce)`；`tests/a11y.test.mjs` 静态守护 |

验证：`cargo test --workspace --locked` 95 项全过；`npm run check`、`npm run typecheck`、`npm test`（18/18）、`cargo fmt --check`、`cargo clippy -D warnings` 全部通过。

## 6. CLI 用法

```bash
ruoyi serve [--addr 127.0.0.1:8080] [--pg-dsn postgres://...] [--data-dir data] [--no-captcha]
ruoyi migrate [--pg-dsn postgres://...]  # 建表 + 幂等种子数据
ruoyi bt compile "请对 http://10.0.0.1:8080/api/users?userId=7 进行未授权访问测试，并且不要修改数据。" --tier BT-L2
ruoyi bt decode "<BabelTele 文本>"
ruoyi bt check --src brief.md --dst brief.bt   # 实体保留率必须为 1.0，否则非 0 退出
ruoyi bt list                          # 内嵌词表统计
ruoyi harness demo [--tier BT-L2] [--goal "..."] [--workdir dir]   # 离线 EDG + GDR/CCS + 账本演示
ruoyi harness graph                    # 打印 EDG 执行决策图
ruoyi version
```

`ruoyi bt compile` 示例输出（BT-L2，实体保留率 1.0）：

```
对 http://10.0.0.1:8080/api/users?userId=7 进行 unauth access 测试; 目标是 read other user 的 pwd; ∧ ¬ mod ∀ 数据.
```

---

## 7. 测试

```bash
# 测试使用真实 PostgreSQL：通过 RUOYI_TEST_PG_DSN 指定测试库（默认本地 ruoyi_test）；
# 每个测试开始会重建 public schema，因此请勿指向生产库。
export RUOYI_TEST_PG_DSN="postgres://postgres:postgres@127.0.0.1:5432/ruoyi_test?sslmode=disable"
cargo test --workspace
```

当前共 95 项测试全部通过（全部运行在 PostgreSQL 上）：

- `ruoyi-core`（4）：分页解析、PBKDF2 口令、HS512 JWT 往返与篡改拒绝
- `ruoyi-babeltele`（11）：实体识别、BT-L0~L3 递进压缩与保真、回译、SMFT 折叠与无损解引用、Agent 通道强制 BabelTele、纯中文散文拒收、报告/漏洞详情中文豁免、锚点篡改拒绝
- `ruoyi-harness`（15）：EDG 校验、守卫求值、决策库准入/净节省阈值、CCS 证书、Token 账本、FreeHand 提示词约 200 词且唯一工具、transcript 被模型编辑后重载、真实 bash 执行器、Mock 执行器、GDR+CCS 完整 3 次替换（节省 63.04%）、AgentBus 策略
- `ruoyi-domain`（14）：授权/覆盖谓词、范围校验（公共后缀/过宽网段）、主机匹配、通配拦截优先级、证据门槛、指纹、中文报告结构、criteria 验收与版本区间判定
- `ruoyi-store`（2 + seed 1）：SQL 改写器（`?`→`$n`、camelCase 别名加引号、CAST 类型不误伤）、PostgreSQL 通用 CRUD / `RETURNING` 主键 / 复合主键；幂等种子数据完整性（用户/权限/任务/报告/统计/序列重置/技能 35 个）
- `ruoyi-server` 单元测试（14 项，含蜜罐模式检测、OPSEC UA 注入、LLM 拒答判定、权限通配、AES-GCM 加密/脱敏、S3 SigV4 签名、结构化数据解析（JSON/JSONL/CSV/TSV/ZIP/GZ））+ 端到端测试（6 项）：若依认证流程（验证码/登录/权限/动态路由/退出）、系统 CRUD 与监控、业务流水线（Harness + BabelTele + 中文报告）、范围/拦截/证据门槛/权限/BabelTele 强制策略、上传下载、**Tunnel 适配（CORS 预检、X-Forwarded-Proto 上传 URL、模拟 Action 接棒的新实例旧 token 会话持久化与共享失效）**
- `ruoyi-server` 扩展测试（4 项，`tests/extended.rs`）：自主引擎完整闭环（规划→3 意图→目标闸门→报告→活动流）、plan-review 与 pause/stop/取消/重跑、原生 HTTP + cookie 会话 + 流量回放 + 范围/Program Profile 硬校验 + 审批一次性放行 + 凭据自检 + 附件上传下载 + 工作区；DOCX 导出（ZIP/OOXML 校验）、流量绑定/复测/回归/谱系、技能/MCP/通知/情报/知识库/模板/归档/LLM 池/评测 10 项全过、MFA 登录两步校验、会话吊销、dataScope 仅本人、首次初始化、Host 白名单守卫
- `ruoyi-server` P2 测试（3 项，`tests/p2.rs`）：代理池 CRUD/批量/订阅/检测 + mihomo 配置 + 代理全停 fail-closed + MITM 记录代理解密 HTTPS 并落库流量 + SSH 跳板出口与任务回执；listener 回连 + 原生 C2 注册/任务审批下发 + Payload Lab 构建/下载/扫描 + OAST 带外命中；TLS 自签/导入/ACME 订单 + hostenv 安装作业与修复 + hostd 状态 + 自更新检查/下载/回滚 + i18n 5 语言 + 遥测指标与 OTLP 导出 + KEV/NVD 情报外网同步
- `ruoyi-server` 成熟平台测试（3 项，`tests/maturity.rs`）：Agent 领域工具链（资产写入/隔离、写回守卫、证据门槛与去重、会话登录+cookie 复用、HTTP 流量角色、回归回放 token>diff>status 断言与对抗式自检、审批待办、差异对比、探活、PoC 骨架、情报检索、脚本/后台作业、js_audit/api_contract/miniapp_audit、图谱总览、意图/目标、BM25 工具检索、命令审计与日志）；事件驱动引擎 + criteria 目标闸门（L4 不可达成 → 两轮后诚实 timeout + 报告）、主智能体对话/纠偏/广播/侧问/会话置顶、范围自动审批三档、批量任务/分类/元数据/关系、设置聚合、92 项宿主工具目录、峰谷调度、LLM 角色路由/定价/原始记录、情报版本区间/同步水位/资产指纹反查、MCP 健康检查、WebShell 台账、报告版本与一漏洞一 docx zip、诊断包、流量保留清理、listener/C2 多形态回连地址；环境能力探测（92 项宿主工具真实检测 + 联网搜索/视觉/小程序解包/SSH 隧道 4 项能力，含未配置提示与配置后真实执行 mock 网关、明文 wxapkg 解包与路径穿越拒绝、资产自动登记）
- 前端冒烟（`frontend/smoke.mjs`，Node 直接加载 Cloudflare Worker 模块）：静态资源回退、`/api` 代理登录、getInfo、任务运行（3 次 CCS 替换 / 3480 节省 token）、中文漏洞详情、报告导出、后端不可达 502 / 未配置 503
- `ruoyi-server` P0 工作台测试（2 项，`tests/workbench.rs`）：任务聚合工作台、批量控制（归档/恢复/删除）、任务级拦截规则/资产/范围/目标/约束/意图/LLM 绑定 CRUD、覆盖图；漏洞分组/深入验证/活跃复测/资产树/导出 zip、资产 DSL 搜索与统计、流量交换查看/blob/导出/清理/重试、可编辑设置（批量保存/安全加固/动态 Host 白名单/搜索测试）、MFA 恢复码、对话工作台（SSE 流式输出/会话列表/置顶/批量删除/附件上传/提及候选）、全局搜索/侧边栏/活跃任务/统计
- `ruoyi-server` 附件能力测试（2 项，`tests/artifacts.rs`）：附件数量/容量配额后台可配置与校验、整包 zip 下载（manifest + 同名去重 + 审计）、JSON 信封下钻/CSV/JSONL/ZIP 数据在线查看、图片与文档预览 meta/分页/重新生成接口
- `ruoyi-server` P0 加固测试（3 项，`tests/hardening.rs`）：调度选主/租约续期与丢失检测、日志落库与查询、登录锁定与口令策略、敏感配置加密/脱敏/占位符保护、统一审计脱敏、S3 对象存储上传/回源/删除、Harness 断点续跑
- `ruoyi-server` P1 企业认证与流式测试（2 项，`tests/p1_enterprise.rs`）：任务详情/控制数据权限 403、OIDC mock IdP 授权码全流程与自动开通/state 防重放、LLM SSE 流式与每日预算硬闸、知识库全文检索与日志、报告 HTML/PDF 导出与版本 diff
- `ruoyi-server` P2 加固测试（2 项，`tests/p2_hardening.rs`）：MCP SSE/Streamable HTTP/stdio 成功路径、cron 触发器同分钟幂等、任务优先级队列排序、告警记录与节流、SMTP mock 发信、漏洞自动复测 verified/no_traffic、/readyz 与 /metrics（含 token 保护）、WebSocket 终端真实连接回显
- `ruoyi-server` 接线与深化测试（3 项，`tests/wiring.rs`）：Agent 可见性过滤/技能注入/MCP 工具与使用统计、蜜罐 block/audit、OPSEC UA 注入、LLM 拒答重试、设置白名单与配置审计；调度循环（定时触发器到期判定、通知队列重试与退避、自动 GC、流量保留清理、内置情报刷新、资产 DNS 补全）、引擎并发队列入队与 drain；API Token 认证/吊销、成本报表、附件图片预览与不支持类型提示
- `ruoyi-server` P1/P2 扩展测试（3 项，`tests/p1p2.rs`）：Agent 配置/提示词版本与预览/重置/链路/触发器执行/可见性/LLM 覆盖、技能上传与文件树（含路径穿越拒绝）/使用统计/缺失/删除、MCP 刷新与 HTTP 调用、SSE 日志与活动流；情报配置/取消/探测/EPSS/PoC/nuclei 同步、知识库统计与分面、通知元数据与 Telegram/限流、报告在线编辑与版本、资源调优与 GC；C2 启停/Payload/会话与任务审批、WebShell 探测/批量/交互/登记资产/审计时间线、出口状态总览

---

## 8. 与 Pojun 的对应关系（节选）

| Pojun（Go） | ruoyi（Rust） | 说明 |
|-------------|---------------|------|
| `cmd/pojun` | `crates/ruoyi-cli` | `ruoyi serve/migrate/bt/harness` |
| `server/server.go` 路由 | `crates/ruoyi-server/src/lib.rs` | 若依风格 `/system` `/monitor` `/common` `/tool` + `/business` 扩展 |
| `server/auth.go`（JWT + 初始化口令） | `ruoyi-server::routes::auth` + `ruoyi-core::crypto` | 若依 `admin/admin123` 种子账号 + 验证码 + HS512 JWT + 登录/操作日志 |
| `agent/planner.go` / `worker.go` / `mainagent.go` | `ruoyi-server::routes::run` + `ruoyi-harness` | Planner/Worker/Reporter 角色档案；任务流水线经 AgentBus 编排 |
| `agent/tools_http.go` 等工具 | `ruoyi-harness::executor`（唯一 bash）+ `freehand` | 遵循 FreeHand 单一 `bash` 工具哲学；HTTP/证据/漏洞写回由业务接口与流水线完成 |
| `agent/compaction.go` 等上下文机制 | `freehand::Transcript`（模型自控编辑）+ `babeltele::smft` | 不做自动压缩；模型编辑 transcript；SMFT T1/T2/T3 记忆折叠 |
| `db/*.go`（PostgreSQL） | `ruoyi-store`（PostgreSQL） | 幂等 schema + 种子；`DATABASE_URL`/`RUOYI_PG_DSN` 外部连接；专用 DB 工作线程 + 自动重连 + 序列重置；适配 GitHub Actions 跨接棒持久化 |
| `report/*.go`（手写 OOXML） | `ruoyi-domain::report` | 中文 Markdown 报告与漏洞详情，走 BabelTele 报告/详情豁免通道 |
| `intercept/`、范围 S 系列 | `ruoyi-domain::{intercept,scope}` | 确定性规则匹配 + 授权谓词 + 隔离区 + 越界记账 |
| HarnessMM `sar_v2.mjs`（GDR/CCS） | `ruoyi-harness::{gdr,ccs,edg,meter}` | 决策库准入、确定性守卫、替换证书、账本 |
| FreeHand `prompt.md` / `tool_specs` | `ruoyi-harness::freehand` | 201 词运行时说明 + `bash` Schema + 可编辑上下文 |
| BabelTele 白皮书 / `babeltele.py` | `ruoyi-babeltele` | 词表、四级压缩、回译、保真闸门、信封、三层审计、SMFT |

---

## 9. 许可与声明

- 仅用于**已获得明确授权**的安全评估与教学研究；使用者需自行确保测试目标在授权范围内，并遵守当地法律法规。
- 本重构保留原项目的安全边界设计（范围控制、拦截规则、证据门槛、BabelTele 审计），但不对任何滥用行为负责。
