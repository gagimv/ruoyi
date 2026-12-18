# ruoyi-console — Cloudflare Workers 前端

前后端分离架构中的**前端层**：静态资源 + Worker 反向代理，部署在 Cloudflare Workers；后端运行在 GitHub Actions，通过 Cloudflare Tunnel 暴露。

```
浏览器
  │  https://ruoyi-console.<subdomain>.workers.dev
  ▼
Cloudflare Workers（本目录）
  ├── /              → public/ 静态资源（index.html / app.js / styles.css，无构建步骤）
  └── /api/*         → fetch(BACKEND_ORIGIN + 去掉 /api 的路径)
                         │
                         ▼
              Cloudflare Tunnel（Public Hostname，如 https://ruoyi-api.example.com）
                         │
                         ▼
              GitHub Actions 内的 ruoyi serve（127.0.0.1:8080）
                         │
                         ▼
              外部 PostgreSQL（数据 + 登录会话跨接棒持久化）
```

同源 `/api` 代理的好处：浏览器只访问 Worker 域名，不需要关心后端 Tunnel 域名、没有跨域预检、不会暴露后端地址；后端也支持可配置 CORS（`RUOYI_CORS_ORIGINS`），如需直连 Tunnel 域名也可行。

## 文件

| 文件 | 说明 |
|------|------|
| `wrangler.toml` | Worker 名称、静态资源绑定 `ASSETS`、变量 `BACKEND_ORIGIN` |
| `src/worker.js` | Worker 入口：`/healthz`、`/api/*` 反向代理、其余交给静态资源 |
| `public/index.html` `app.js` `styles.css` | 若依风格控制台 SPA（原生 ES Module，无构建） |
| `dev-server.mjs` | 本地开发服务器（静态资源 + `/api` 代理，行为与 Worker 一致，无需 wrangler） |
| `package.json` | `dev` / `check` / `deploy` / `tail` 脚本 |

## 部署步骤

1. **后端先上线**：在 GitHub 仓库配置 Secrets（`RUOYI_PG_DSN`、`CLOUDFLARE_TUNNEL_TOKEN`，可选 `RUOYI_JWT_SECRET`），运行 `.github/workflows/backend-tunnel.yml`（`workflow_dispatch` 手动触发，可填保活分钟数）。
2. **配置 Cloudflare Tunnel 的 Public Hostname**：Cloudflare Zero Trust → Networks → Tunnels → 你的 Tunnel → Public Hostname，例如 `ruoyi-api.example.com` → 服务 `http://127.0.0.1:8080`（Tunnel 与后端跑在同一个 Actions runner 上）。
3. **修改 `wrangler.toml` 的 `BACKEND_ORIGIN`** 为上一步的 Tunnel 域名（或部署后在 Cloudflare Dashboard → Workers → ruoyi-console → Settings → Variables 修改）。
4. **部署 Worker 前端**：

```bash
cd frontend
npx wrangler login          # 首次
npx wrangler deploy         # 部署到 https://ruoyi-console.<subdomain>.workers.dev
```

> 可选：在 Cloudflare Zero Trust → Access 中为 Worker 域名或 Tunnel 域名加一层邮箱/OTP 登录保护，避免控制台公开暴露。

## 本地开发

```bash
# 1) 本地启动后端（连接 PostgreSQL）
cd ..
export DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/ruoyi?sslmode=disable"
cargo run -p ruoyi-cli -- serve --no-captcha

# 2) 启动前端 dev server（静态资源 + /api 代理到 127.0.0.1:8080）
cd frontend
BACKEND_ORIGIN=http://127.0.0.1:8080 node dev-server.mjs
# 打开 http://127.0.0.1:8787 ，默认账号 admin / admin123
```

也可以直接 `npx wrangler dev`（使用 wrangler 本地运行时 + `[vars] BACKEND_ORIGIN`）。

## 页面与接口对应

- 登录：`GET /api/captchaImage` → `POST /api/login` → `GET /api/getInfo`（token 存 `localStorage`，请求头 `Authorization: Bearer <token>`）
- 仪表盘：`/api/business/dashboard/overview`、`/api/business/babel/stats`、`/api/business/harness/stats`
- 渗透任务：`/api/business/task/list|POST|DELETE`、`POST /api/business/task/{id}/run`、`GET /api/business/task/{id}`
- 漏洞管理：`/api/business/finding/list`、`GET /api/business/finding/{id}/detail`（中文详情）、`GET /api/business/finding/{id}/export`
- 资产/范围/拦截/报告/智能体：`/api/business/{asset,scope,intercept,report,agent}/*`
- Harness 图谱：`/api/business/harness/graph|stats|runs|run/{id}|demo`
- BabelTele：`/api/business/babel/compile|decode|seal|stats|messages`
- 系统管理与监控：`/api/system/*`、`/api/monitor/*`

## 注意事项

- 登录会话存储在 PostgreSQL `sys_session` 表：后端 Action 重启/接棒后旧 token 仍然有效，前端无需强制重新登录；验证码在内存中，重新登录时刷新即可。
- 若前端由 Worker 同源代理访问后端，`BACKEND_ORIGIN` 指向 Tunnel 的 Public Hostname；若后端 Action 未运行，`/api/*` 会返回 `{code:502,msg:"后端不可达…"}`，前端会直接提示。
- Worker 免费版单请求 CPU 时间很短，这里只做静态资源与流式代理（`fetch` 透传），不消耗额外 CPU；大文件下载同样透传 `resp.body`。
