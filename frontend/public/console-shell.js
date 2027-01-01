// Console「战情指挥台」后台外壳与视图增强模块
// 纯 JS ES Module：只负责登录后的后台外壳、导航重组、状态栏、通知待办、Hero 页头与表格体验增强。
// 不修改任何 API 请求语义、权限判断（复用 hasPerm）、原有视图业务逻辑与事件绑定。

export const DOMAINS = [
  { id: "situation", label: "态势", en: "SITUATION", icon: "dashboard", items: ["dashboard", "chat", "engine", "server", "online"] },
  { id: "targets", label: "目标", en: "TARGETS", icon: "crosshair", items: ["tasks", "workbench", "templates", "scopes", "assets", "sync", "vulnintel", "fingerprint"] },
  { id: "results", label: "战果", en: "RESULTS", icon: "bug", items: ["findings", "traffic", "workspace", "reports", "hexbrain", "detection", "harness"] },
  { id: "actions", label: "行动", en: "ACTIONS", icon: "terminal", items: ["c2", "webshells", "payload", "ssh", "commands", "tools", "proxy", "clash", "intercept", "asset-intercept", "approvals", "lateral"] },
  { id: "system", label: "系统", en: "SYSTEM", icon: "sliders", items: ["llm", "gateway", "llmrecords", "agents", "experts", "mcp", "skills", "toolmgr", "knowledge", "notify", "logs", "settings", "help"] },
  { id: "governance", label: "治理", en: "GOVERNANCE", icon: "shield", items: ["users", "roles", "dicts", "configs", "notices", "operlog", "logininfor", "credentials", "rsi", "babel", "eval", "ops"] },
];

// 页面眉标英文短码与简洁功能描述（原 .pg-head 标题/副标题优先保留，本表为兜底与补充）
export const PAGE_META = {
  dashboard: { en: "OVERVIEW", mode: "dash", desc: "系统全局运行态势、任务与漏洞汇总及模型 Token 消耗趋势。" },
  chat: { en: "CHAT", fullbleed: true, desc: "与主智能体实时对话，下达目标、追问进展并查看工具执行过程。" },
  tasks: {
    en: "TASK QUEUE",
    desc: "统一编排渗透与安全测试任务队列，跟踪进度、Token 消耗与产出。",
    actions: [
      { label: "＋ 新建任务", sel: "#t-add", primary: true },
      { label: "批量创建", sel: "#t-batch-add" },
      { label: "分类管理", sel: "#t-cat-mgr" },
      { label: "刷新", sel: "#t-refresh" },
    ],
    statsTabs: [
      { label: "运行中/暂停", sel: '.tab[data-ttab="running"] .tab-count' },
      { label: "已完成", sel: '.tab[data-ttab="completed"] .tab-count' },
      { label: "未完成", sel: '.tab[data-ttab="unfinished"] .tab-count' },
      { label: "已归档", sel: '.tab[data-ttab="archived"] .tab-count' },
    ],
  },
  workbench: { en: "TASK WORKSPACE", fullbleed: true, desc: "单任务作战工作台。" },
  findings: {
    en: "VULNERABILITY FINDINGS",
    desc: "跨任务漏洞汇总与证据复核，支持严重度/状态筛选、复测与报告导出。",
    actions: [{ label: "导出当前结果", text: "导出" }],
    statsPick: [0, 1, 2, 3],
  },
  traffic: { en: "TRAFFIC & REPLAY", desc: "按任务检索与回放 HTTP 流量，查看请求响应与敏感字段标记。" },
  commands: { en: "TOOL EXECUTIONS", desc: "检索各任务的工具与命令执行记录及返回摘要。" },
  llmrecords: { en: "LLM TRANSCRIPTS", desc: "查看各任务的模型对话录制、调用耗时与失败详情。" },
  assets: { en: "ASSET INVENTORY", desc: "资产指纹与组件台账，支持 DSL 检索、企业视图与隔离管理。" },
  sync: { en: "ASSET SYNC", desc: "外部测绘与数据源同步任务配置及执行历史。" },
  workspace: { en: "WORKSPACE FILES", desc: "浏览与管理任务工作区中的过程文件、脚本与落地证据。" },
  llm: { en: "MODEL & ROUTING", desc: "管理模型配置、额度与路由优先级，星标为当前激活配置。" },
  gateway: { en: "MODEL GATEWAY", desc: "模型网关轮询与角色路由策略配置及运行状态。" },
  agents: { en: "AGENT CONFIG", desc: "配置 Planner / Worker / 专家等 Agent 的模型、工具与提示词策略。" },
  experts: { en: "EXPERT CENTER", desc: "专家 Agent 可见性与四通道调用（面板 / @提及 / 自动路由 / HTTP-MCP）管理。" },
  hexbrain: { en: "HEXBRAIN INTEL", desc: "公开报告全文、绕过库、Payloads 与 KEV/EPSS 情报检索。" },
  detection: { en: "AI ATTACK DEFENCE", desc: "ThreatDefence 规则回放、蜜饵/Tripwire 防护与发包前 OPSEC 预检。" },
  mcp: { en: "MCP SERVERS", desc: "MCP 服务接入、连通测试、工具发现与在线调用。" },
  skills: { en: "SKILL LIBRARY", desc: "技能库清单、启停状态与使用范围管理。" },
  toolmgr: { en: "CUSTOM TOOLS", desc: "自定义命令/脚本工具的注册、参数模板与测试。" },
  notify: { en: "NOTIFICATIONS", desc: "通知渠道、消息模板与推送投递记录管理。" },
  vulnintel: { en: "VULN INTEL", desc: "漏洞情报库检索、CVE 详情与受影响资产关联。" },
  fingerprint: { en: "FINGERPRINT LIBRARY", fullbleed: true, desc: "确定性 Web 指纹规则库、来源与置信度分布、识别结果与 FOFA/Quake 反查。" },
  knowledge: { en: "KNOWLEDGE BASE", desc: "知识库文档与经验条目检索维护。" },
  help: { en: "HELP & DOCS", desc: "控制台使用指南、快捷键与接口说明。" },
  proxy: { en: "PROXY POOL", desc: "代理池节点质量、可用率与轮换策略状态。" },
  clash: { en: "CLASH NODES", desc: "Clash 订阅与节点选择、测速和分组切换。" },
  ssh: { en: "SSH TUNNELS", desc: "SSH 跳板与端口转发通道配置和连通状态。" },
  tools: { en: "HOST TOOLS", desc: "宿主机渗透工具目录、预装与修复任务管理。" },
  c2: { en: "LISTENERS & C2", desc: "监听器与 C2 会话管理、上线状态与任务下发。" },
  payload: { en: "PAYLOAD LAB", desc: "载荷生成与实验室参数配置。" },
  webshells: { en: "WEBSHELL LEDGER", desc: "WebShell 连接台账、存活检测与操作记录。" },
  intercept: { en: "INTERCEPT RULES", desc: "命令/网络拦截规则配置、启停与命中统计。" },
  "asset-intercept": { en: "ASSET INTERCEPT", desc: "资产级拦截规则与例外清单维护。" },
  approvals: { en: "APPROVAL QUEUE", desc: "拦截审批队列：规则与安全裁判转 ask 的待办审批、超时策略与求值测试。" },
  logs: { en: "SYSTEM LOGS", desc: "后端实时日志流（planner / worker / 数据库 / 流量）。" },
  settings: { en: "SYSTEM SETTINGS", desc: "平台运行参数、安全防线、OPSEC 指纹与模型行为集中配置。" },
  scopes: { en: "SCOPE & AUTHORIZATION", desc: "授权范围、域名/IP 白名单与审批记录管理。" },
  reports: { en: "REPORT CENTER", desc: "渗透测试报告生成、预览与导出管理。" },
  harness: { en: "HARNESS GRAPH", desc: "HarnessMM 可执行决策图谱与探索节点查询。" },
  rsi: { en: "RSI SELF-EVOLUTION", desc: "Agent RSI Harness 自进化评测、候选提案与持久经验库。" },
  babel: { en: "BABELTELE BUS", desc: "BabelTele Agent 间通信总线消息与压缩指标。" },
  engine: { en: "ENGINE & ACTIVITY", desc: "调度引擎运行状态、并发槽位与实时活动流。" },
  credentials: { en: "CREDENTIALS & CONSTRAINTS", desc: "任务凭据、认证约束与使用策略管理。" },
  templates: { en: "TASK TEMPLATES", desc: "任务模板与 Playbook 预设维护。" },
  eval: { en: "EVALUATION & SELFTEST", desc: "内置评测集与自检任务运行、结果对比。" },
  lateral: { en: "RESOURCE SCHEDULING", desc: "横向资源与执行节点调度状态。" },
  ops: { en: "CERTS / HOST / UPDATE", desc: "证书管理、宿主机助手状态与系统版本更新。" },
  users: { en: "USER MANAGEMENT", desc: "系统用户账号、角色分配与状态管理。" },
  roles: { en: "ROLE MANAGEMENT", desc: "角色定义、菜单与按钮权限授权配置。" },
  dicts: { en: "DICTIONARIES", desc: "系统字典类型与字典数据维护。" },
  configs: { en: "PARAMETERS", desc: "若依参数配置表查询与维护。" },
  notices: { en: "ANNOUNCEMENTS", desc: "系统通知公告发布与上下架管理。" },
  online: { en: "ONLINE USERS", desc: "当前在线会话列表与强制下线操作。" },
  operlog: { en: "OPERATION LOGS", desc: "后台操作审计日志查询与详情查看。" },
  logininfor: { en: "LOGIN LOGS", desc: "账号登录成功/失败审计与异常排查。" },
  server: { en: "SERVER MONITOR", desc: "后端进程 CPU、内存、运行时长与操作系统信息监控。" },
};

const ICON_PATHS = {
  dashboard: '<rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/>',
  crosshair: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1.4"/>',
  bug: '<rect x="8" y="6" width="8" height="14" rx="4"/><path d="M19 7l-3 2.5M5 7l3 2.5M19 13h-3M5 13h3M18 19l-2.8-2M6 19l2.8-2M12 2v4"/>',
  terminal: '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="m7 8 4 4-4 4M12 16h5"/>',
  sliders: '<line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="2" y1="14" x2="6" y2="14"/><line x1="10" y1="8" x2="14" y2="8"/><line x1="18" y1="16" x2="22" y2="16"/>',
  shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>',
  search: '<circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.5" y2="16.5"/>',
  bell: '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 8-3 8h18s-3-1-3-8"/><path d="M13.7 21a2 2 0 0 1-3.4 0"/>',
  moon: '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>',
  chevronRight: '<polyline points="9 18 15 12 9 6"/>',
  chevronDown: '<polyline points="6 9 12 15 18 9"/>',
  ellipsis: '<circle cx="5" cy="12" r="1.3"/><circle cx="12" cy="12" r="1.3"/><circle cx="19" cy="12" r="1.3"/>',
};

export function iconSvg(name, cls = "") {
  const body = ICON_PATHS[name] || ICON_PATHS.sliders;
  return '<svg' + (cls ? ' class="' + cls + '"' : '') + ' viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + body + "</svg>";
}

/** 纯函数：按权限过滤并生成域列表；未显式映射的 NAV 项自动归入兜底域，保证入口永不丢失。 */
export function resolveDomains(navItems, hasPermFn, tFn) {
  const flat = navItems.flatMap((g) => g.items.map((it) => ({ ...it, group: g.group })));
  const mapped = new Set();
  const domains = DOMAINS.map((d) => {
    const items = d.items
      .map((k) => flat.find((x) => x.key === k))
      .filter(Boolean)
      .map((it) => {
        mapped.add(it.key);
        return it;
      });
    return {
      id: d.id,
      label: tFn ? tFn("oc.dom." + d.id, d.label) : d.label,
      en: d.en,
      icon: d.icon,
      items,
      home: items[0] ? items[0].key : "dashboard",
    };
  });
  const orphans = flat.filter((it) => !mapped.has(it.key));
  for (const it of orphans) {
    const targetId = it.group === "系统管理" || it.group === "系统监控" ? "governance" : "situation";
    const dom = domains.find((d) => d.id === targetId);
    if (dom) {
      dom.items.push(it);
      if (!dom.items.length) dom.home = it.key;
    }
  }
  return domains
    .map((d) => ({ ...d, items: d.items.filter((it) => !hasPermFn || hasPermFn(it.perm)), }))
    .map((d) => ({ ...d, home: d.items[0] ? d.items[0].key : d.home }))
    .filter((d) => d.items.length > 0);
}

export function domainForPage(page, domains) {
  for (const d of domains) {
    const item = d.items.find((it) => it.key === page);
    if (item) return { domain: d, item };
  }
  const fallback = domains[0] || { id: "situation", label: "态势", en: "SITUATION", items: [] };
  return { domain: fallback, item: fallback.items[0] || null };
}

export function fmtBytesGB(bytes) {
  const gb = Number(bytes) / (1024 * 1024 * 1024);
  if (!Number.isFinite(gb) || gb <= 0) return "";
  const rounded = Math.round(gb);
  if (Math.abs(gb - rounded) < 0.05 || gb >= 10) return rounded + "G";
  return gb.toFixed(1) + "G";
}

export function fmtRunTimeCompact(runTime) {
  const s = String(runTime || "").trim();
  if (!s) return "—";
  const m = s.match(/(\d+)\s*天\s*(?:(\d+)\s*小时)?\s*(?:(\d+)\s*分钟)?/);
  if (m) {
    const d = Number(m[1] || 0), h = Number(m[2] || 0), min = Number(m[3] || 0);
    if (d > 0) return d + "d " + h + "h";
    if (h > 0) return h + "h" + String(min).padStart(2, "0") + "m";
    return min + "m";
  }
  return s;
}

export function classifyHeader(title, index, totalCols) {
  const t = String(title || "").replace(/\s+/g, "");
  if (!t) return index === 0 ? "oc-col-check" : "";
  if (/^(ID|编号|序号|#)$/i.test(t)) return "oc-col-id";
  if (/时间|日期|时长/.test(t)) return "oc-col-time";
  if (/^(状态|严重度|结果|级别|类型|模式|方法)$/.test(t)) return "oc-col-status";
  if (/^(资产|关联资产|主机)$/.test(t)) return "oc-col-ref";
  if (/操作|动作/.test(t) && index >= totalCols - 2) return "oc-col-ops";
  if (/Token|用量|数量|资产数|漏洞数|调用|耗时|大小|端口/.test(t)) return "oc-col-num";
  if (/^(任务|名称|标题|漏洞名称|路径)$/.test(t)) return "oc-col-name";
  if (/^(目标|URL|域名|地址)$/i.test(t)) return "oc-col-target";
  return "";
}

function stripHtmlToText(html, doc) {
  const div = doc.createElement("div");
  div.innerHTML = String(html || "");
  return (div.textContent || div.innerText || "").replace(/\s+/g, " ").trim();
}

/** 工厂：绑定一次后台会话的外壳控制器（重渲染前 cleanup 防定时器/监听器泄漏）。 */
export function createConsoleShell(deps) {
  const { state, api, hasPerm, esc, t, openModal } = deps;
  let domains = [];
  let subTimer = null;
  let serverTimer = null;
  let observer = null;
  let observerDebounce = null;
  let boundDoc = false;
  let lastSubDomainId = "";
  let sidebarInfo = { tasksRunning: 0, approvalsPending: 0, findingsHigh: 0, findingsTotal: 0 };
  const onDocClick = () => {
    closeDropdowns();
  };
  let lastMenuTrigger = null;
  const onKeyEsc = (ev) => {
    if (ev.key === "Escape") {
      closeDropdowns();
      const trigger = lastMenuTrigger;
      if (trigger) {
        try { trigger.focus(); } catch {}
        lastMenuTrigger = null;
      }
    }
  };
  const onResize = () => updateSubnavOverflow();

  function cleanup() {
    if (subTimer) { clearInterval(subTimer); subTimer = null; }
    if (serverTimer) { clearInterval(serverTimer); clearTimeout(serverTimer); serverTimer = null; }
    if (observerDebounce) { clearTimeout(observerDebounce); observerDebounce = null; }
    if (observer) { observer.disconnect(); observer = null; }
    if (boundDoc && typeof document !== "undefined") {
      document.removeEventListener("click", onDocClick);
      document.removeEventListener("keydown", onKeyEsc);
      window.removeEventListener("resize", onResize);
      boundDoc = false;
    }
  }

  function closeDropdowns() {
    const ids = ["oc-crumb-menu", "oc-more-menu", "oc-bell-pop", "user-menu"];
    for (const id of ids) {
      const el = document.getElementById(id);
      if (el) el.style.display = "none";
    }
    const cb = document.getElementById("oc-crumb-btn");
    if (cb) cb.setAttribute("aria-expanded", "false");
    const bb = document.getElementById("oc-bell-btn");
    if (bb) bb.setAttribute("aria-expanded", "false");
    const ub = document.getElementById("btn-user");
    if (ub) ub.setAttribute("aria-expanded", "false");
  }

  function navLabel(it) {
    return t("nav." + it.key, it.title);
  }

  function railBadgeForDomain(d) {
    if (d.id === "targets" && Number(sidebarInfo.tasksRunning) > 0) return String(sidebarInfo.tasksRunning);
    if (d.id === "actions" && Number(sidebarInfo.approvalsPending) > 0) return String(sidebarInfo.approvalsPending);
    return "";
  }

  function shellHTML(navItems, userLabel) {
    cleanup();
    domains = resolveDomains(navItems, hasPerm, t);
    const railHtml = domains.map((d) => {
      const rb = railBadgeForDomain(d);
      return '<a class="oc-rail-item" href="#/' + d.home + '" data-domain="' + d.id + '" data-active="false" title="' + esc(d.label) + '">' +
        iconSvg(d.icon) + "<span>" + esc(d.label) + "</span>" +
        '<span class="oc-rail-badge" data-rail-badge="' + d.id + '"' + (rb ? "" : ' style="display:none"') + ">" + esc(rb) + "</span></a>";
    }).join("");
    const mobileHtml = domains.map((d) =>
      '<a href="#/' + d.home + '" data-domain="' + d.id + '" data-active="false">' + iconSvg(d.icon) + "<span>" + esc(d.label) + "</span></a>",
    ).join("");
    const initial = String(userLabel || state.user?.nickName || state.user?.userName || "R").slice(0, 1).toUpperCase();
    const langOptions = deps.locales.map((l) => '<option value="' + l + '"' + (state.lang === l ? " selected" : "") + ">" + l + "</option>").join("");

    return '<div class="oc-layout">' +
      '<aside class="oc-rail" aria-label="作战域导航">' +
        '<a class="oc-brand" href="#/dashboard" title="若依控制台"><img src="/favicon.ico" alt="若依"/><span class="oc-brand-tag">若依版</span></a>' +
        '<nav class="oc-rail-nav" id="oc-rail-nav">' + railHtml + "</nav>" +
        '<div class="oc-rail-foot" title="运行中任务 Worker 数"><b id="oc-rail-workers">—</b><span>WORKERS</span></div>' +
      "</aside>" +
      '<div class="oc-body">' +
        '<div class="oc-statusbar" id="oc-statusbar" role="status" title="点击查看服务监控详情">' +
          '<span class="oc-edition">若依 · RUST</span>' +
          '<span title="GitHub Actions Runner CPU 使用率">CPU <span id="oc-st-cpu">—</span></span><span class="oc-sep"></span>' +
          '<span title="GitHub Actions Runner 内存占用">内存 <span id="oc-st-mem">—</span><span class="oc-sub" id="oc-st-mem-total"></span></span><span class="oc-sep"></span>' +
          '<span id="oc-st-disk-wrap" title="GitHub Actions Runner 磁盘占用">磁盘 <span id="oc-st-disk">—</span></span><span class="oc-sep"></span>' +
          '<span id="oc-st-disk-b-wrap" title="HuggingFace 剩余空间">磁盘B <span id="oc-st-disk-b">—</span></span><span class="oc-sep"></span>' +
          '<span><span class="oc-up-label">运行 </span><span id="oc-st-up">—</span></span>' +
        "</div>" +
        '<header class="oc-topbar">' +
          '<div class="oc-crumb-wrap"><div class="oc-crumbs">' +
            '<span class="oc-crumb-app">若依</span>' + iconSvg("chevronRight", "oc-sep-ico") +
            '<button class="oc-crumb-btn" id="oc-crumb-btn" aria-haspopup="menu" aria-expanded="false" title="切换本域页面">' +
              '<span id="oc-crumb-dom">态势</span><span>›</span><b id="crumb">仪表盘</b>' + iconSvg("chevronDown", "oc-sep-ico") +
            "</button></div>" +
            '<div class="oc-dropdown" id="oc-crumb-menu" role="menu" style="display:none"></div>' +
          "</div>" +
          '<nav class="oc-subnav" id="oc-subnav" aria-label="主导航（域内功能）"></nav>' +
          '<div class="oc-bell-wrap"><button class="oc-iconbtn" id="oc-subnav-more" title="展开本域全部页面" aria-label="展开全部页面" style="display:none">' + iconSvg("ellipsis") + "</button>" +
            '<div class="oc-dropdown oc-dd-right" id="oc-more-menu" style="display:none"></div></div>' +
          '<div class="oc-top-actions">' +
            '<span class="oc-live" id="oc-live" title="运行中任务 Worker"><i></i><span id="oc-live-txt">— WORKERS · LIVE</span></span>' +
            '<button class="oc-search-trigger" id="oc-search-btn" title="全局搜索与页面直达（Ctrl/⌘+K）">' + iconSvg("search") + '<span class="oc-search-label">搜索 / 跳转</span><kbd>⌘K</kbd></button>' +
            '<select id="lang-select" class="lang-select" title="界面语言" aria-label="界面语言">' + langOptions + "</select>" +
            '<button class="icon-btn oc-iconbtn" id="btn-update" title="有新版本可更新" aria-label="检查更新" style="display:none">↻</button>' +
            '<div class="oc-bell-wrap"><button class="icon-btn oc-iconbtn" id="oc-bell-btn" title="通知与待办" aria-label="通知与待办" aria-haspopup="dialog" aria-expanded="false">' + iconSvg("bell") + '<span class="oc-bell-badge" id="oc-bell-badge" style="display:none"></span></button>' +
              '<div class="oc-bell-pop" id="oc-bell-pop" style="display:none">' +
                '<div class="oc-pop-head"><span>通知与待办</span><span class="oc-sub" id="oc-bell-sub"></span></div>' +
                '<div class="oc-pop-metrics">' +
                  '<button class="oc-pop-metric" data-go="approvals"><b id="oc-bm-approval">0</b><span>待审批拦截</span></button>' +
                  '<button class="oc-pop-metric" data-go="findings"><b id="oc-bm-high">0</b><span>高危发现</span></button>' +
                  '<button class="oc-pop-metric" data-go="tasks"><b id="oc-bm-running">0</b><span>运行中任务</span></button>' +
                "</div>" +
                '<div class="oc-notice-list" id="oc-notice-list"><div class="empty" style="padding:14px 10px;font-size:12px;color:var(--muted)">点击加载最新公告…</div></div>' +
                '<div class="oc-pop-foot"><a href="#/notify">通知推送设置</a><a href="#/notices">全部公告</a></div>' +
              "</div></div>" +
            '<button class="icon-btn oc-iconbtn" id="btn-theme" title="切换主题" aria-label="切换明暗主题">' + iconSvg(state.theme === "dark" ? "sun" : "moon") + "</button>" +
            '<div class="oc-avatar-wrap"><button class="oc-avatar-btn" id="btn-user" aria-haspopup="menu" aria-expanded="false" title="个人账号">' + esc(initial) + "</button>" +
              '<div class="user-menu" id="user-menu" role="menu" style="display:none">' +
                '<div class="user-menu-head"><b>' + esc(state.user?.nickName || userLabel || "") + "</b><span>" + esc(state.user?.userName || "") + "</span></div>" +
                '<button type="button" data-act="profile">个人资料</button>' +
                '<button type="button" data-act="pwd">修改密码</button>' +
                '<button type="button" data-act="mfa">MFA 与恢复码</button>' +
                '<button type="button" data-act="revoke">吊销登录会话</button>' +
                '<button type="button" data-act="density" id="oc-density-item">切换紧凑表格密度</button>' +
                '<button type="button" data-act="logout" class="danger" id="btn-logout">退出登录</button>' +
              "</div></div>" +
          "</div>" +
        "</header>" +
        '<div class="oc-workspace"><div id="oc-hero-slot"></div><main class="content" id="content" role="main" tabindex="-1"></main></div>' +
      "</div>" +
    "</div>" +
    '<nav class="oc-mobile-nav" id="oc-mobile-nav" aria-label="移动端作战域">' + mobileHtml + "</nav>";
  }

  function updateSubnavOverflow() {
    const nav = document.getElementById("oc-subnav");
    if (!nav) return;
    const over = nav.scrollWidth > nav.clientWidth + 1;
    nav.dataset.overflow = over ? "true" : "false";
    const more = document.getElementById("oc-subnav-more");
    if (more) more.style.display = over ? "inline-flex" : "none";
  }

  function syncNav(page) {
    if (!domains.length) domains = resolveDomains(deps.navItems, hasPerm, t);
    const { domain, item } = domainForPage(page, domains);
    document.querySelectorAll(".oc-rail-item").forEach((el) => {
      el.dataset.active = el.dataset.domain === domain.id ? "true" : "false";
    });
    document.querySelectorAll("#oc-mobile-nav a").forEach((el) => {
      el.dataset.active = el.dataset.domain === domain.id ? "true" : "false";
    });
    const crumbDom = document.getElementById("oc-crumb-dom");
    if (crumbDom) crumbDom.textContent = domain.label;
    const crumb = document.getElementById("crumb");
    if (crumb) crumb.textContent = item ? navLabel(item) : domain.label;

    const sub = document.getElementById("oc-subnav");
    if (sub) {
      const domChanged = lastSubDomainId !== domain.id;
      if (domChanged || sub.dataset.page !== page || !sub.children.length) {
        sub.innerHTML = domain.items.map((it) =>
          '<a href="#/' + it.key + '" data-key="' + it.key + '" data-active="' + (it.key === page ? "true" : "false") + '"' + (it.key === page ? ' aria-current="page"' : "") + ">" + esc(navLabel(it)) + "</a>",
        ).join("");
        sub.dataset.page = page;
      } else {
        sub.querySelectorAll("a").forEach((a) => {
          const active = a.dataset.key === page;
          a.dataset.active = active ? "true" : "false";
          if (active) a.setAttribute("aria-current", "page");
          else a.removeAttribute("aria-current");
        });
      }
      lastSubDomainId = domain.id;
      updateSubnavOverflow();
      // 手动横向滚动居中当前项，绝不触发纵向滚动跳动
      const activeA = sub.querySelector('a[data-active="true"]');
      if (activeA) {
        const target = activeA.offsetLeft - sub.clientWidth / 2 + activeA.offsetWidth / 2;
        sub.scrollLeft = Math.max(0, target);
      }
    }

    const ddHtml = '<div class="oc-dd-title">' + esc(domain.label) + " · 本域页面</div>" + domain.items.map((it) =>
      '<a class="oc-dd-item" href="#/' + it.key + '" data-active="' + (it.key === page ? "true" : "false") + '"><span>' + esc(navLabel(it)) + "</span>" + (it.key === page ? "<span>●</span>" : "") + "</a>",
    ).join("");
    const cm = document.getElementById("oc-crumb-menu");
    if (cm) cm.innerHTML = ddHtml;
    const mm = document.getElementById("oc-more-menu");
    if (mm) mm.innerHTML = ddHtml;
    applySidebarBadges();
  }

  function applySidebarBadges() {
    const rw = document.getElementById("oc-rail-workers");
    if (rw) rw.textContent = String(sidebarInfo.tasksRunning ?? 0);
    const lt = document.getElementById("oc-live-txt");
    if (lt) lt.textContent = String(sidebarInfo.tasksRunning ?? 0) + " WORKERS · LIVE";
    for (const d of domains) {
      const el = document.querySelector('[data-rail-badge="' + d.id + '"]');
      if (!el) continue;
      const v = railBadgeForDomain(d);
      el.textContent = v;
      el.style.display = v ? "" : "none";
    }
    const badge = document.getElementById("oc-bell-badge");
    if (badge) {
      const n = Number(sidebarInfo.approvalsPending || 0);
      badge.textContent = n > 99 ? "99+" : String(n);
      badge.style.display = n > 0 ? "" : "none";
    }
    const setTxt = (id, v) => { const e = document.getElementById(id); if (e) e.textContent = String(v ?? 0); };
    setTxt("oc-bm-approval", sidebarInfo.approvalsPending);
    setTxt("oc-bm-high", sidebarInfo.findingsHigh);
    setTxt("oc-bm-running", sidebarInfo.tasksRunning);
  }

  let sidebarBusy = false;
  let serverBusy = false;

  async function loadSidebarInfo() {
    if (!state.token || sidebarBusy) return;
    sidebarBusy = true;
    try {
      const r = await api("/business/sidebar-status");
      sidebarInfo = { ...sidebarInfo, ...(r.data || r || {}) };
      applySidebarBadges();
    } catch {} finally { sidebarBusy = false; }
  }

  function fmtRemainBytes(bytes) {
    const b = Number(bytes);
    if (!Number.isFinite(b) || b < 0) return "—";
    const gb = b / (1024 * 1024 * 1024);
    if (gb >= 10) return gb.toFixed(1) + "GB";
    if (gb >= 1) return gb.toFixed(2) + "GB";
    const mb = b / (1024 * 1024);
    return (mb >= 100 ? mb.toFixed(0) : mb.toFixed(1)) + "MB";
  }

  function setHot(el, val) {
    if (!el) return;
    if (Number.isFinite(val) && val >= 85) el.classList.add("oc-hot");
    else el.classList.remove("oc-hot");
  }

  async function loadServerStatus() {
    if (!state.token || document.hidden || serverBusy) return;
    serverBusy = true;
    try {
      await loadServerStatusInner();
    } catch {} finally { serverBusy = false; }
  }

  async function loadServerStatusInner() {
    if (deps.hasPerm && !deps.hasPerm("monitor:server:list")) {
      const up = document.getElementById("oc-st-up");
      if (up && up.textContent === "—") up.textContent = "LIVE";
      return;
    }
    try {
      const r = await api("/monitor/server");
      const cpu = document.getElementById("oc-st-cpu");
      let cpuPct = null;
      if (r.cpu && Number(r.cpu.total) > 0) cpuPct = Math.round((Number(r.cpu.used || 0) / Number(r.cpu.total)) * 100);
      else if (r.cpu && typeof r.cpu.usage === "number") cpuPct = Math.round(r.cpu.usage);
      if (cpu && cpuPct !== null && cpuPct >= 0 && cpuPct <= 100) {
        cpu.textContent = cpuPct + "%";
        setHot(cpu, cpuPct);
      } else if (cpu) cpu.textContent = "—";

      const mem = document.getElementById("oc-st-mem");
      const memTotalEl = document.getElementById("oc-st-mem-total");
      const mt = Number(r.mem?.total || 0);
      if (mem && mt > 0) {
        const mp = Number(r.mem?.usage || ((Number(r.mem?.used || 0) / mt) * 100));
        mem.textContent = Math.round(mp) + "%";
        if (memTotalEl) memTotalEl.textContent = " / " + fmtBytesGB(mt);
        setHot(mem, mp);
      } else if (mem) {
        mem.textContent = "—";
        if (memTotalEl) memTotalEl.textContent = "";
      }

      const disk = document.getElementById("oc-st-disk");
      const diskWrap = document.getElementById("oc-st-disk-wrap");
      const files = Array.isArray(r.sysFiles) ? r.sysFiles.filter((f) => Number(f.total) > 0) : [];
      if (disk) {
        if (files.length) {
          const dp = Math.max(...files.map((f) => Number(f.usage) || 0));
          disk.textContent = Math.round(dp) + "%";
          setHot(disk, dp);
          const freeB = Math.min(...files.map((f) => Number(f.free || 0) || 0));
          const totalB = Number(files[0].total) || 0;
          if (diskWrap && totalB > 0) diskWrap.title = "GitHub Actions Runner 磁盘：已用 " + dp.toFixed(1) + "%（剩余约 " + fmtRemainBytes(freeB) + " / 共 " + fmtRemainBytes(totalB) + "）";
        } else {
          disk.textContent = "—";
          if (diskWrap) diskWrap.title = "GitHub Actions Runner 磁盘占用";
        }
      }
      const diskB = document.getElementById("oc-st-disk-b");
      const diskBWrap = document.getElementById("oc-st-disk-b-wrap");
      const hf = r.hfDisk || null;
      if (diskB) {
        if (hf && hf.available === true && Number(hf.total) > 0) {
          const freeB = Math.max(0, Number(hf.free) || 0);
          const usageB = Number(hf.usage) || 0;
          const freeText = fmtRemainBytes(freeB);
          diskB.textContent = freeText;
          setHot(diskB, usageB);
          const tip = "HuggingFace 剩余空间：" + freeText + "（已用 " + fmtRemainBytes(Number(hf.used) || 0) + " / 配额 " + fmtRemainBytes(Number(hf.total)) + "）"
            + (hf.repoId ? "\n仓库：" + hf.repoId : "")
            + (hf.stale ? "\n（显示最近一次成功缓存）" : "");
          diskB.title = tip;
          if (diskBWrap) diskBWrap.title = tip;
        } else {
          diskB.textContent = "—";
          setHot(diskB, 0);
          const reason = hf && hf.configured ? (hf.lastError ? "读取失败：" + hf.lastError : "容量同步中…") : "未配置 HuggingFace 持久化";
          if (diskBWrap) diskBWrap.title = "HuggingFace 剩余空间（" + reason + "）";
          diskB.title = reason;
        }
      }
      const up = document.getElementById("oc-st-up");
      if (up) up.textContent = fmtRunTimeCompact(r.jvm?.runTime || r.uptime || "");
    } catch {}
  }

  function startPolling() {
    loadSidebarInfo();
    loadServerStatus();
    subTimer = setInterval(() => { if (!document.hidden) loadSidebarInfo(); }, 15000);
    serverTimer = setInterval(() => { if (!document.hidden) loadServerStatus(); }, 10000);
    observer = new MutationObserver((muts) => {
      // 只关心内容节点增删；忽略我们自己只加 class 的操作（class 变更本就不触发 childList）
      const relevant = muts.some((m) => m.target && m.target.id !== "oc-hero-slot");
      if (!relevant) return;
      if (observerDebounce) clearTimeout(observerDebounce);
      observerDebounce = setTimeout(() => {
        observerDebounce = null;
        const page = state.page;
        enhanceContentDom(page);
        refreshHeroStats(page);
      }, 160);
    });
    const content = document.getElementById("content");
    if (content) observer.observe(content, { childList: true, subtree: true });
  }

  function findActionButton(content, action) {
    if (action.sel) {
      const b = content.querySelector(action.sel);
      if (b) return b;
    }
    if (action.text) {
      return [...content.querySelectorAll("button")].find((b) => (b.textContent || "").trim().includes(action.text)) || null;
    }
    return null;
  }

  function computeHeroStats(page, meta, content) {
    if (meta.statsTabs) {
      const rows = meta.statsTabs.map((s) => {
        const el = content.querySelector(s.sel);
        return { label: s.label, value: el ? (el.textContent || "").trim() || "0" : "0" };
      });
      if (rows.some((r) => r.value !== "")) return rows;
    }
    // 从顶层 .stat-grid 提取前 4 个统计块
    const grid = meta.absorbStats === false ? null : content.querySelector(":scope > .stat-grid") || content.querySelector(".stat-grid");
    if (grid) {
      const stats = [...grid.querySelectorAll(":scope > .stat")];
      const picks = meta.statsPick || [0, 1, 2, 3];
      const chosen = picks.map((i) => stats[i]).filter(Boolean);
      if (chosen.length >= 2) {
        return chosen.map((st) => ({
          label: (st.querySelector(".stat-label")?.textContent || "").trim(),
          value: (st.querySelector(".stat-num")?.textContent || "").trim(),
        }));
      }
    }
    return [];
  }

  function renderHeroStatsHtml(stats) {
    if (!stats.length) return "";
    const n = Math.min(4, Math.max(2, stats.length));
    return '<div class="oc-stat-strip n' + n + '">' + stats.slice(0, 4).map((s) =>
      '<div class="oc-stat-tile"><div class="oc-stat-label">' + esc(s.label) + '</div><div class="oc-stat-value">' + esc(s.value || "—") + "</div></div>",
    ).join("") + "</div>";
  }

  function renderHero(page) {
    const slot = document.getElementById("oc-hero-slot");
    const content = document.getElementById("content");
    if (!slot || !content) return;
    const meta = PAGE_META[page] || {};
    content.classList.remove("oc-hero-absorb-pghead", "oc-hero-absorb-stats");
    content.querySelectorAll(".stat-grid.oc-absorbed").forEach((g) => g.classList.remove("oc-absorbed"));

    if (meta.fullbleed) {
      slot.innerHTML = "";
      return;
    }
    if (meta.mode === "dash") {
      slot.innerHTML = "";
      ensureDashEyebrow(content);
      return;
    }

    const pgHead = content.querySelector(":scope > .pg-head") || content.querySelector(".pg-head");
    const pgTitle = (pgHead?.querySelector(".pg-title, h1, h2")?.textContent || "").trim();
    const pgSub = (pgHead?.querySelector(".pg-sub")?.textContent || "").trim();
    const navItem = (deps.navItems.flatMap((g) => g.items)).find((it) => it.key === page);
    const { domain } = domainForPage(page, domains.length ? domains : resolveDomains(deps.navItems, hasPerm, t));
    const title = pgTitle || (navItem ? navLabel(navItem) : page);
    const desc = pgSub || meta.desc || "";
    const eyebrow = domain.en + " / " + (meta.en || String(page).toUpperCase().replace(/-/g, " "));

    const stats = computeHeroStats(page, meta, content);
    const statHtml = renderHeroStatsHtml(stats);
    // 仅当统计确实被吸收进 Hero 时才隐藏原 stat-grid（信息零丢失，直接作用于精确节点）
    const statGrid = content.querySelector(":scope > .stat-grid") || content.querySelector(".stat-grid");
    const absorbStatsOk = stats.length >= 2 && !meta.statsTabs && statGrid && !statGrid.querySelector("button, input, select");
    if (absorbStatsOk) statGrid.style.display = "none";
    if (pgHead && !pgHead.querySelector("button, input, select, a")) pgHead.style.display = "none";

    slot.innerHTML =
      '<section class="oc-hero"><div class="oc-hero-inner"><div class="oc-hero-main">' +
        '<div class="oc-eyebrow"><i></i><span>' + esc(eyebrow) + "</span></div>" +
        '<h1 class="oc-hero-title">' + esc(title) + "</h1>" +
        (desc ? '<p class="oc-hero-desc">' + esc(desc) + "</p>" : "") +
        '<div class="oc-hero-actions" id="oc-hero-actions"></div>' +
      "</div>" +
      '<div id="oc-hero-stats">' + statHtml + "</div>" +
      "</div></section>";

    const actBox = document.getElementById("oc-hero-actions");
    if (actBox && Array.isArray(meta.actions)) {
      actBox.innerHTML = meta.actions.map((a, i) =>
        '<button type="button" class="btn' + (a.primary ? " btn-primary" : "") + '" data-oc-act="' + i + '">' + esc(a.label) + "</button>",
      ).join("");
      actBox.onclick = (ev) => {
        const b = ev.target.closest("[data-oc-act]");
        if (!b) return;
        const a = meta.actions[Number(b.dataset.ocAct)];
        const target = a && findActionButton(content, a);
        if (target) target.click();
      };
      markDelegateSources(page, content);
    } else if (actBox) {
      actBox.innerHTML = "";
    }
  }

  function markDelegateSources(page, content) {
    const meta = PAGE_META[page] || {};
    // 先恢复上一轮标记（防止切 Tab 后某些按钮本已重建）
    content.querySelectorAll(".oc-delegate-src").forEach((el) => el.classList.remove("oc-delegate-src"));
    if (!Array.isArray(meta.actions)) return;
    for (const a of meta.actions) {
      if (!a.sel) continue; // 纯文本匹配可能是通用按钮，不隐藏原位置按钮
      const el = content.querySelector(a.sel);
      if (el) el.classList.add("oc-delegate-src");
    }
  }

  function refreshHeroStats(page) {
    if (state.page !== page) return;
    const meta = PAGE_META[page] || {};
    if (meta.fullbleed || meta.mode === "dash") return;
    const content = document.getElementById("content");
    const box = document.getElementById("oc-hero-stats");
    if (!content || !box) return;
    // 异步加载完成后 .pg-head / stat-grid 才出现的页面，补吸收一次
    if (!content.classList.contains("oc-hero-absorb-pghead") && content.querySelector(".pg-head") && page !== "dashboard") {
      renderHero(page);
      return;
    }
    const stats = computeHeroStats(page, meta, content);
    const curTiles = box.querySelectorAll(".oc-stat-tile");
    if (stats.length && curTiles.length === Math.min(4, stats.length)) {
      stats.slice(0, 4).forEach((s, i) => {
        const v = curTiles[i].querySelector(".oc-stat-value");
        if (v && v.textContent !== (s.value || "—")) v.textContent = s.value || "—";
      });
    } else {
      box.innerHTML = renderHeroStatsHtml(stats);
      if (stats.length >= 2 && !meta.statsTabs) {
        const grid = content.querySelector(":scope > .stat-grid") || content.querySelector(".stat-grid");
        if (grid && grid.querySelectorAll(":scope > .stat").length >= 2 && !grid.querySelector("button, input, select")) {
          grid.style.display = "none";
        }
      }
    }
  }

  function ensureDashEyebrow(content) {
    const head = content.querySelector(".dash-hero .dash-hero-head > div");
    if (head && !head.querySelector(".oc-eyebrow")) {
      const eb = document.createElement("div");
      eb.className = "oc-eyebrow";
      eb.style.marginBottom = "5px";
      eb.innerHTML = '<i></i><span>SITUATION / OVERVIEW</span>';
      head.insertBefore(eb, head.firstChild);
    }
  }

  function enhanceContentDom(page) {
    const content = document.getElementById("content");
    if (!content) return;
    if (page === "dashboard") ensureDashEyebrow(content);

    // 原视图把页签放在右对齐 flex 行（位于 pg-head 与 stat-grid 之间）：
    // 页头与统计卡被 Hero 吸收后，页签若仍右对齐会悬在半空；改为左对齐并紧贴下方主卡片。
    content.querySelectorAll(":scope > div").forEach((div) => {
      if (div.dataset.ocTidy === "1") return;
      const tabsEl = div.querySelector(".tabs");
      if (!tabsEl) return;
      if ((div.style.justifyContent || "").replace(/\s+/g, "") !== "flex-end") return;
      if (div.textContent.trim().length > 60) return;
      div.dataset.ocTidy = "1";
      div.classList.add("oc-tidy-tabs");
      div.style.justifyContent = "flex-start";
      div.style.marginBottom = "10px";
    });

    // 表格列宽分类（每行只处理一次，幂等安全）
    content.querySelectorAll("table").forEach((table) => {
      const ths = [...table.querySelectorAll("thead th")].map((th) => (th.textContent || "").trim());
      if (!ths.length) return;
      const cols = ths.map((t, i) => classifyHeader(t, i, ths.length));
      table.querySelectorAll("tbody tr").forEach((tr) => {
        if (tr.dataset.ocCol) return;
        const tds = tr.children;
        if (!tds.length || tds[0].colSpan > 1) return;
        tr.dataset.ocCol = "1";
        for (let i = 0; i < tds.length; i++) {
          if (cols[i]) tds[i].classList.add(cols[i]);
        }
      });
    });

    // 任务页分页控件下沉至表格底部（移动原 DOM 节点，onclick/onchange 完整保留）
    if (page === "tasks") {
      markDelegateSources(page, content);
      const pageSize = content.querySelector("#t-page-size");
      const card = pageSize ? pageSize.closest(".card") : content.querySelector(".card");
      const body = card ? card.querySelector(":scope > .card-body") : null;
      if (pageSize && body) {
        let pager = body.querySelector(":scope > .oc-pager");
        const needMove = pageSize.parentElement !== pager;
        if (needMove) {
          if (!pager) {
            pager = document.createElement("div");
            pager.className = "oc-pager";
            body.appendChild(pager);
          }
          ["#t-page-size", "#t-page-prev", "#t-page-info", "#t-page-next"].forEach((sel) => {
            const el = body.querySelector(sel) || card.querySelector(sel);
            if (el) pager.appendChild(el);
          });
        }
      }
    }
  }

  function afterView(page) {
    renderHero(page);
    enhanceContentDom(page);
    // 若视图在后台异步二次填充，补一次延迟刷新
    setTimeout(() => {
      if (state.page === page && document.getElementById("content")) {
        enhanceContentDom(page);
        refreshHeroStats(page);
      }
    }, 900);
  }

  function clearHero() {
    const slot = document.getElementById("oc-hero-slot");
    if (slot) slot.innerHTML = "";
  }

  function bindShellEvents(handlers) {
    if (boundDoc) {
      document.removeEventListener("click", onDocClick);
      document.removeEventListener("keydown", onKeyEsc);
      window.removeEventListener("resize", onResize);
    }
    document.addEventListener("click", onDocClick);
    document.addEventListener("keydown", onKeyEsc);
    window.addEventListener("resize", onResize);
    boundDoc = true;

    const langSel = document.getElementById("lang-select");
    if (langSel) langSel.onchange = () => handlers.onLang(langSel.value);

    const themeBtn = document.getElementById("btn-theme");
    if (themeBtn) themeBtn.onclick = () => handlers.onTheme();

    const searchBtn = document.getElementById("oc-search-btn");
    if (searchBtn) searchBtn.onclick = () => handlers.onOpenSearch("");

    const statusBar = document.getElementById("oc-statusbar");
    if (statusBar) statusBar.onclick = () => { location.hash = hasPerm("monitor:server:list") ? "#/server" : "#/settings"; };

    // 面包屑与更多下拉
    const crumbBtn = document.getElementById("oc-crumb-btn");
    const crumbMenu = document.getElementById("oc-crumb-menu");
    if (crumbBtn && crumbMenu) {
      crumbBtn.onclick = (ev) => {
        ev.stopPropagation();
        const open = crumbMenu.style.display === "none";
        closeDropdowns();
        lastMenuTrigger = open ? crumbBtn : null;
        crumbMenu.style.display = open ? "block" : "none";
        crumbBtn.setAttribute("aria-expanded", String(open));
      };
      crumbMenu.onclick = (ev) => { if (ev.target.closest("a")) closeDropdowns(); };
    }
    const moreBtn = document.getElementById("oc-subnav-more");
    const moreMenu = document.getElementById("oc-more-menu");
    if (moreBtn && moreMenu) {
      moreBtn.onclick = (ev) => {
        ev.stopPropagation();
        const open = moreMenu.style.display === "none";
        closeDropdowns();
        moreMenu.style.display = open ? "block" : "none";
      };
      moreMenu.onclick = (ev) => { if (ev.target.closest("a")) closeDropdowns(); };
    }

    // 子导航横向滚轮支持（仅溢出时拦截纵向滚轮）
    const sub = document.getElementById("oc-subnav");
    if (sub) {
      sub.addEventListener("wheel", (ev) => {
        if (sub.scrollWidth <= sub.clientWidth + 1) return;
        if (Math.abs(ev.deltaY) <= Math.abs(ev.deltaX)) return;
        sub.scrollLeft += ev.deltaY;
        ev.preventDefault();
      }, { passive: false });
    }

    // 通知铃铛与待办弹层
    const bellBtn = document.getElementById("oc-bell-btn");
    const bellPop = document.getElementById("oc-bell-pop");
    if (bellBtn && bellPop) {
      bellBtn.onclick = (ev) => {
        ev.stopPropagation();
        const open = bellPop.style.display === "none";
        closeDropdowns();
        bellPop.style.display = open ? "block" : "none";
        bellBtn.setAttribute("aria-expanded", String(open));
        if (open) loadNoticesOnce(true);
      };
      bellPop.onclick = (ev) => {
        ev.stopPropagation();
        const m = ev.target.closest("[data-go]");
        if (m) {
          closeDropdowns();
          location.hash = "#/" + m.dataset.go;
          return;
        }
        const n = ev.target.closest("[data-notice-idx]");
        if (n && Array.isArray(bellPop.__notices)) {
          const item = bellPop.__notices[Number(n.dataset.noticeIdx)];
          if (item) {
            const text = stripHtmlToText(item.noticeContent, document);
            closeDropdowns();
            openModal(item.noticeTitle || "通知公告", '<div style="font-size:12px;color:var(--muted);margin-bottom:10px">' + esc(item.createTime || "") + '</div><div style="white-space:pre-wrap;line-height:1.8;font-size:13px;color:var(--text)">' + esc(text || "（无正文）") + "</div>");
          }
        }
        const link = ev.target.closest("a");
        if (link) closeDropdowns();
      };
    }

    // 用户菜单
    const userBtn = document.getElementById("btn-user");
    const userMenu = document.getElementById("user-menu");
    if (userBtn && userMenu) {
      userBtn.onclick = (ev) => {
        ev.stopPropagation();
        const open = userMenu.style.display === "none";
        closeDropdowns();
        lastMenuTrigger = open ? userBtn : null;
        userMenu.style.display = open ? "block" : "none";
        userBtn.setAttribute("aria-expanded", String(open));
      };
      userMenu.onclick = async (ev) => {
        ev.stopPropagation();
        const btn = ev.target.closest("button");
        if (!btn) return;
        const act = btn.dataset.act;
        userMenu.style.display = "none";
        if (act === "logout") handlers.onLogout();
        else if (act === "profile") handlers.onProfile();
        else if (act === "pwd") handlers.onPwd();
        else if (act === "mfa") handlers.onMfa();
        else if (act === "revoke") handlers.onRevoke();
        else if (act === "density") {
          const cur = document.documentElement.dataset.ocDensity === "compact" ? "" : "compact";
          if (cur) document.documentElement.dataset.ocDensity = cur;
          else delete document.documentElement.dataset.ocDensity;
          localStorage.setItem("ruoyi_oc_density", cur);
          deps.toast && deps.toast(cur ? "已切换为紧凑表格密度" : "已恢复舒适表格密度");
        }
      };
    }
    const savedDensity = localStorage.getItem("ruoyi_oc_density");
    if (savedDensity === "compact") document.documentElement.dataset.ocDensity = "compact";
  }

  let noticesLoaded = false;
  async function loadNoticesOnce(force = false) {
    const list = document.getElementById("oc-notice-list");
    if (!list || (noticesLoaded && !force)) return;
    list.innerHTML = '<div style="padding:12px 10px;font-size:12px;color:var(--muted)">加载公告中…</div>';
    try {
      const r = await api("/system/notice/list?pageNum=1&pageSize=5");
      const rows = r.rows || (r.data && r.data.rows) || [];
      const pop = document.getElementById("oc-bell-pop");
      if (pop) pop.__notices = rows;
      noticesLoaded = true;
      list.innerHTML = rows.length
        ? rows.map((n, i) => '<button type="button" class="oc-notice-item" data-notice-idx="' + i + '"><b>' + esc(n.noticeTitle || "公告") + '</b><span>' + esc(n.createTime || "") + " · " + esc(String(n.remark || "系统")) + "</span></button>").join("")
        : '<div style="padding:14px 10px;font-size:12px;color:var(--muted)">暂无公告</div>';
    } catch (e) {
      list.innerHTML = '<div style="padding:12px 10px;font-size:12px;color:var(--muted)">公告接口暂不可用，可直接查看上方待办</div>';
    }
  }

  function bootChrome() {
    startPolling();
  }

  function setTheme(t) {
    const b = document.getElementById("btn-theme");
    if (b) b.innerHTML = iconSvg(t === "dark" ? "sun" : "moon");
  }

  return {
    shellHTML,
    bindShellEvents,
    syncNav,
    afterView,
    clearHero,
    cleanup,
    bootChrome,
    setTheme,
    refreshSidebar: loadSidebarInfo,
  };
}
