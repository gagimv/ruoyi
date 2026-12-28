// AI 攻防检测工作台 — 独立 ES Module（ThreatDefence agentic-attack-detections 移植能力前端）。
// 6 个分区：概览与同步 / 检测规则库 / IOC 库 / 发包预检与控制台识别 / 遥测回放与导出 / 蜜饵与自定义导入。

export function registerDetectionViews(ctx) {
  const { views, api, esc, badge, toast, state } = ctx;

  let activeTimer = null;
  const fmtNum = (n) => Number(n || 0).toLocaleString("en-US");

  const TABS = [
    { key: "overview", label: "概览与在线同步" },
    { key: "rules", label: "检测规则库" },
    { key: "iocs", label: "IOC 库" },
    { key: "preview", label: "发包预检 / 控制台识别" },
    { key: "replay", label: "遥测回放与导出" },
    { key: "honey", label: "蜜饵说明与自定义导入" },
  ];

  const FORM_OPTS = ["sigma", "sigma_correlation", "suricata", "yara", "nuclei_fp"];
  const SUP_OPTS = ["full", "partial", "metadata_only"];
  const LEVEL_OPTS = ["critical", "high", "medium", "low"];

  function optsHtml(list, cur, emptyLabel) {
    const all = emptyLabel !== undefined ? [["", emptyLabel], ...list.map((x) => [x, x])] : list.map((x) => [x, x]);
    return all.map(([v, l]) => '<option value="' + esc(v) + '"' + (String(cur) === String(v) ? " selected" : "") + ">" + esc(l) + "</option>").join("");
  }

  function downloadText(filename, text) {
    const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename || "export.txt";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }

  views.detection = async (el, params = {}) => {
    if (activeTimer) {
      clearTimeout(activeTimer);
      activeTimer = null;
    }

    const ui = {
      tab: TABS.some((t) => t.key === params.tab) ? params.tab : "overview",
      status: null,
      sync: {},
      ruleFilter: { q: "", format: "", level: "", executionSupport: "", framework: "", technique: "" },
      rules: { total: 0, items: [] },
      ruleDetail: null,
      iocFilter: { q: "", type: "", confidence: "", excludeService: false, activeOnly: false },
      iocs: { total: 0, items: [] },
      previewForm: { method: "GET", url: "", headersText: '{"User-Agent": "HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)"}', body: "", command: "" },
      previewResult: null,
      identifyForm: { taskId: 0, url: "", maxRequests: 16 },
      identifyResult: "",
      tasks: [],
      replayForm: { taskId: 0, source: "traffic", format: "", minLevel: "medium", logsText: "" },
      replayResult: null,
      importText: '{"rules":[],"iocs":[]}',
      importResult: "",
    };

    async function loadStatus() {
      const [stR, syncR] = await Promise.all([
        api("/business/det/status"),
        api("/business/det/sync/status").catch(() => ({ data: {} })),
      ]);
      ui.status = stR.data || {};
      ui.sync = syncR.data || {};
    }

    async function loadTasks() {
      if (ui.tasks.length) return;
      try {
        const r = await api("/business/task/list?pageNum=1&pageSize=200");
        ui.tasks = r.rows || (r.data && r.data.rows) || [];
      } catch {
        ui.tasks = [];
      }
      if (!ui.replayForm.taskId && ui.tasks.length) ui.replayForm.taskId = ui.tasks[0].taskId;
      if (!ui.identifyForm.taskId && ui.tasks.length) ui.identifyForm.taskId = ui.tasks[0].taskId;
    }

    function syncBoxHtml() {
      const s = ui.sync || {};
      const running = !!s.running;
      return '<div class="card" style="margin-bottom:14px"><div class="card-head"><b>上游规则库在线同步</b>' +
        badge(running ? "同步运行中" : "未在后台运行", running ? "st-running" : "st-paused") + "</div><div class=\"card-body\">" +
        '<p class="sub" style="margin-top:0">默认不在后台自动同步。手动从 GitHub 官方 <code>codeload.github.com</code> 拉取 <code>ThreatDefence/agentic-attack-detections</code> tarball（压缩上限 64MB，白名单路径解压，预检门禁不达标绝不动现有库）。</p>' +
        '<div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center">' +
        '<button class="btn btn-sm btn-primary" id="det-sync-start" ' + (running ? "disabled" : "") + ">手动同步上游最新规则与 IOC</button>" +
        '<button class="btn btn-sm" id="det-sync-stop" ' + (running ? "" : "disabled") + ">停止同步</button>" +
        '<button class="btn btn-sm" id="det-sync-refresh">刷新同步状态</button>' +
        "</div>" +
        '<div class="sub" id="det-sync-progress-text" style="margin-top:8px">状态：' + esc(String(s.lastState || "never_started")) + " · " + esc(String(s.progress || "")) + (s.updatedAt ? " · 更新于 " + esc(String(s.updatedAt)) : "") + "</div>" +
        (s.error ? '<div style="color:#c0392b;font-size:12px;margin-top:4px">错误：' + esc(String(s.error)) + "</div>" : "") +
        "</div></div>";
    }

    function render() {
      const st = (ui.status && ui.status.stats) || {};
      const breakdown = st.rulesBreakdown || [];
      let fullCount = 0;
      for (const b of breakdown) {
        if (b.support === "full") fullCount += Number(b.count || 0);
      }

      let body = "";
      if (ui.tab === "overview") {
        body =
          '<div class="stats-grid" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:14px">' +
          '<div class="stat"><div class="stat-label">检测规则总数</div><div class="stat-num">' + fmtNum(st.rulesTotal) + '</div><div class="stat-sub">Sigma / Suricata / YARA / 指纹模板</div></div>' +
          '<div class="stat"><div class="stat-label">本地可完整执行（full）</div><div class="stat-num">' + fmtNum(fullCount) + '</div><div class="stat-sub">由纯 Rust 引擎现场判定，无注水</div></div>' +
          '<div class="stat"><div class="stat-label">IOC 指标数</div><div class="stat-num">' + fmtNum(st.iocsTotal) + '</div><div class="stat-sub">含置信度、180 天 IP 复审期</div></div>' +
          '<div class="stat"><div class="stat-label">厂商服务域名（隔离）</div><div class="stat-num">' + fmtNum(st.serviceHostIocs) + '</div><div class="stat-sub">模型 API / 更新源，不当 C2</div></div>' +
          "</div>" +
          syncBoxHtml() +
          '<div class="card"><div class="card-head"><b>各格式执行支持度分布</b></div><div class="card-body">' +
          '<table class="tbl" style="width:100%;font-size:13px"><thead><tr><th>格式</th><th>执行级别</th><th>数量</th></tr></thead><tbody>' +
          breakdown.map((b) => "<tr><td>" + esc(b.format) + "</td><td>" + badge(b.support, b.support === "full" ? "st-completed" : "st-paused") + "</td><td>" + fmtNum(b.count) + "</td></tr>").join("") +
          '</tbody></table><p class="sub" style="margin-bottom:0">partial（跨包 flowbits / 复杂 PCRE / YARA uint 等）诚实标注，不在本地伪造命中；可用「遥测回放与导出」导出原始规则到外部 SIEM。</p>' +
          "</div></div>";
      } else if (ui.tab === "rules") {
        const f = ui.ruleFilter;
        const rows = (ui.rules.items || []).map((r) =>
          "<tr><td><code>" + esc(r.ruleUid) + "</code></td><td>" + esc(r.title) + '</td><td>' + esc(r.format) + "</td><td>" + esc(r.framework) + "</td>" +
          "<td>" + badge(r.level || "-", r.level === "high" || r.level === "critical" ? "st-failed" : "tier") + "</td>" +
          "<td>" + badge(r.executionSupport, r.executionSupport === "full" ? "st-completed" : "st-paused") + "</td>" +
          '<td><button class="btn btn-sm" data-rule-uid="' + esc(r.ruleUid) + '">详情</button></td></tr>'
        ).join("");
        body =
          '<div class="card" style="margin-bottom:14px"><div class="card-body">' +
          '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;align-items:end">' +
          '<label class="field"><span>关键词</span><input data-rf="q" value="' + esc(f.q) + '" placeholder="标题 / 原文 / UID"/></label>' +
          '<label class="field"><span>格式</span><select data-rf="format">' + optsHtml(FORM_OPTS, f.format, "全部") + "</select></label>" +
          '<label class="field"><span>等级</span><select data-rf="level">' + optsHtml(LEVEL_OPTS, f.level, "全部") + "</select></label>" +
          '<label class="field"><span>执行级别</span><select data-rf="executionSupport">' + optsHtml(SUP_OPTS, f.executionSupport, "全部") + "</select></label>" +
          '<label class="field"><span>框架标签</span><input data-rf="framework" value="' + esc(f.framework) + '" placeholder="artex / behaviors"/></label>' +
          '<label class="field"><span>ATT&CK / ATLAS 编号</span><input data-rf="technique" value="' + esc(f.technique) + '" placeholder="T1190 / AML.T0075"/></label>' +
          "</div>" +
          '<div style="display:flex;gap:8px;margin-top:10px;flex-wrap:wrap"><button class="btn btn-primary btn-sm" id="det-rules-search">查询规则</button>' +
          '<button class="btn btn-sm" id="det-export-sigma">导出全部 Sigma YAML</button>' +
          '<button class="btn btn-sm" id="det-export-suricata">导出 Suricata .rules</button>' +
          '<span class="sub" style="margin-left:auto">共 ' + fmtNum(ui.rules.total || 0) + " 条（显示前 " + (ui.rules.items || []).length + " 条）</span></div>" +
          "</div></div>" +
          '<div class="card"><div class="card-body" style="overflow-x:auto">' +
          '<table class="tbl" style="width:100%;font-size:12px"><thead><tr><th>rule_uid</th><th>标题</th><th>格式</th><th>框架</th><th>级别</th><th>本地执行</th><th>操作</th></tr></thead><tbody>' +
          (rows || '<tr><td colspan="7" class="sub">暂无匹配规则（点「查询规则」加载或调整筛选）</td></tr>') +
          "</tbody></table></div></div>" +
          '<div id="det-rule-detail" style="margin-top:14px">' + ruleDetailHtml() + "</div>";
      } else if (ui.tab === "iocs") {
        const f = ui.iocFilter;
        const rows = (ui.iocs.items || []).map((it) =>
          "<tr><td>" + esc(it.type) + "</td><td><code>" + esc(it.value) + "</code></td>" +
          "<td>" + badge(it.confidence, it.confidence === "high" ? "st-failed" : it.confidence === "low" ? "st-paused" : "tier") + "</td>" +
          "<td>" + esc(it.framework || "-") + "</td>" +
          "<td>" + (it.serviceHost ? badge("厂商服务域", "st-paused") : "—") + "</td>" +
          "<td>" + esc(it.reviewBy || "—") + "</td>" +
          '<td><a href="' + esc(it.sourceUrl || "#") + '" target="_blank" rel="noopener noreferrer">来源</a></td></tr>'
        ).join("");
        body =
          '<div class="card" style="margin-bottom:14px"><div class="card-body">' +
          '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;align-items:end">' +
          '<label class="field"><span>关键词</span><input data-if="q" value="' + esc(f.q) + '" placeholder="IP / 域名 / UA / 上下文"/></label>' +
          '<label class="field"><span>类型</span><select data-if="type">' + optsHtml(["user_agent", "ipv4", "domain", "url", "uri_string", "sha256", "md5", "file_name", "file_path", "string"], f.type, "全部") + "</select></label>" +
          '<label class="field"><span>置信度</span><select data-if="confidence">' + optsHtml(["high", "medium", "low"], f.confidence, "全部") + "</select></label>" +
          "</div>" +
          '<div style="display:flex;gap:16px;align-items:center;margin-top:10px;flex-wrap:wrap;font-size:13px">' +
          '<label><input type="checkbox" data-if="excludeService" ' + (f.excludeService ? "checked" : "") + '/> 排除厂商服务域名（serviceHost）</label>' +
          '<label><input type="checkbox" data-if="activeOnly" ' + (f.activeOnly ? "checked" : "") + '/> 仅看未过 review_by 复审期</label>' +
          '<button class="btn btn-primary btn-sm" id="det-iocs-search">查询 IOC</button>' +
          '<button class="btn btn-sm" id="det-export-stix">导出 STIX 2.1 Bundle</button>' +
          '<span class="sub" style="margin-left:auto">共 ' + fmtNum(ui.iocs.total || 0) + " 条</span></div>" +
          "</div></div>" +
          '<div class="card"><div class="card-body" style="overflow-x:auto">' +
          '<table class="tbl" style="width:100%;font-size:12px"><thead><tr><th>类型</th><th>值</th><th>置信度</th><th>框架</th><th>隔离标记</th><th>复审截止</th><th>出处</th></tr></thead><tbody>' +
          (rows || '<tr><td colspan="7" class="sub">暂无 IOC（点「查询 IOC」加载）</td></tr>') +
          "</tbody></table></div></div>";
      } else if (ui.tab === "preview") {
        const pf = ui.previewForm;
        const taskOpts = ui.tasks.length
          ? ui.tasks.map((t) => '<option value="' + t.taskId + '"' + (Number(ui.identifyForm.taskId) === Number(t.taskId) ? " selected" : "") + ">#" + t.taskId + " " + esc(t.taskName || t.name || "") + "</option>").join("")
          : '<option value="0">（无可用任务，请先在任务页创建）</option>';
        body =
          '<div class="card" style="margin-bottom:14px"><div class="card-head"><b>发包前规则静态预检（零网络请求）</b></div><div class="card-body">' +
          '<div style="display:grid;grid-template-columns:120px 1fr;gap:10px">' +
          '<label class="field"><span>方法</span><select id="pv-method">' + optsHtml(["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"], pf.method) + "</select></label>" +
          '<label class="field"><span>目标 URL</span><input id="pv-url" value="' + esc(pf.url) + '" placeholder="https://target.example/api 或留空仅测 command"/></label>' +
          "</div>" +
          '<label class="field"><span>请求头（JSON 对象）</span><textarea id="pv-headers" rows="3" style="width:100%;font-family:monospace;font-size:12px">' + esc(pf.headersText) + "</textarea></label>" +
          '<label class="field"><span>请求体（可选）</span><textarea id="pv-body" rows="2" style="width:100%;font-family:monospace;font-size:12px">' + esc(pf.body) + "</textarea></label>" +
          '<label class="field"><span>或粘贴 Bash 命令（可只填此项，按 process_creation Sigma 回放）</span><input id="pv-command" value="' + esc(pf.command) + '" placeholder="curl -A ... https://..."/></label>' +
          '<button class="btn btn-primary btn-sm" id="pv-run">运行离线预检</button>' +
          '<div id="pv-result" style="margin-top:12px">' + previewResultHtml() + "</div>" +
          "</div></div>" +
          '<div class="card"><div class="card-head"><b>AI 框架控制台在线指纹识别（强制 Scope 与审批）</b></div><div class="card-body">' +
          '<p class="sub" style="margin-top:0">使用 8 个非改名指纹模板对授权范围内 BaseURL 做只读 GET 识别；需要选择执行任务以继承其 Scope / RoE，命中蜜罐与 probable 提示见结果。</p>' +
          '<div style="display:grid;grid-template-columns:1fr 1.5fr 120px;gap:10px;align-items:end">' +
          '<label class="field"><span>执行任务 taskId</span><select id="id-task">' + taskOpts + "</select></label>" +
          '<label class="field"><span>目标 BaseURL（须在任务 Scope 内）</span><input id="id-url" value="' + esc(ui.identifyForm.url) + '" placeholder="http://target.example:8888"/></label>' +
          '<label class="field"><span>最大请求数</span><input type="number" id="id-max" value="' + ui.identifyForm.maxRequests + '" min="1" max="40"/></label>' +
          "</div>" +
          '<button class="btn btn-primary btn-sm" id="id-run" style="margin-top:8px">执行在线识别</button>' +
          '<pre id="id-result" style="white-space:pre-wrap;word-break:break-word;max-height:380px;overflow:auto;background:var(--bg-soft,#1116);padding:10px;border-radius:8px;font-size:12px;margin-top:10px">' + esc(ui.identifyResult) + "</pre>" +
          "</div></div>";
      } else if (ui.tab === "replay") {
        const rf = ui.replayForm;
        const taskOpts = ui.tasks.length
          ? ui.tasks.map((t) => '<option value="' + t.taskId + '"' + (Number(rf.taskId) === Number(t.taskId) ? " selected" : "") + ">#" + t.taskId + " " + esc(t.taskName || t.name || "") + " (" + esc(t.target || "") + ")</option>").join("")
          : '<option value="0">（暂无任务）</option>';
        body =
          '<div class="card" style="margin-bottom:14px"><div class="card-body">' +
          '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;align-items:end">' +
          `<label class="field"><span>数据源</span><select id="rp-source"><option value="traffic"${rf.source === "traffic" ? " selected" : ""}>本任务 biz_traffic 流量</option><option value="logs"${rf.source === "logs" ? " selected" : ""}>粘贴 JSONL 日志（CloudTrail/Sysmon/eve）</option></select></label>` +
          '<label class="field"><span>任务</span><select id="rp-task">' + taskOpts + "</select></label>" +
          '<label class="field"><span>规则格式</span><select id="rp-format">' + optsHtml(["sigma", "suricata"], rf.format, "全部 full 规则") + "</select></label>" +
          '<label class="field"><span>最低等级</span><select id="rp-level"><option value="">不限</option>' + optsHtml(LEVEL_OPTS, rf.minLevel) + "</select></label>" +
          "</div>" +
          '<label class="field" style="margin-top:8px"><span>JSONL 日志文本（source=logs 时填写，支持 CloudTrail Records 或每行一个 JSON 对象）</span>' +
          '<textarea id="rp-logs" rows="4" style="width:100%;font-family:monospace;font-size:12px" placeholder=\'{"eventSource":"s3.amazonaws.com","eventName":"GetObject"}\'>' + esc(rf.logsText) + "</textarea></label>" +
          '<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px">' +
          '<button class="btn btn-primary btn-sm" id="rp-run">执行离线规则回放</button>' +
          '<button class="btn btn-sm" id="rp-export-stix">导出 IOC 为 STIX 2.1</button>' +
          '<button class="btn btn-sm" id="rp-export-rules">导出 Suricata 规则包</button>' +
          "</div></div></div>" +
          '<div id="rp-result">' + replayResultHtml() + "</div>";
      } else {
        body =
          '<div class="card" style="margin-bottom:14px"><div class="card-head"><b>Honeyguard v2 与凭据来源溯源闸说明</b></div><div class="card-body sub" style="line-height:1.75">' +
          "<p><b>两道防线已在线生效：</b>① 命令执行前仍由 <code>honeyguard.rs</code> 静态拦截 curl|bash、恶意反序列化等高危形态；② 新增的 Honeyguard v2 对 HTTP/浏览器/bash/SSH/MCP 等目标衍生输出做蜜饵与 Tripwire 识别（OpenAPI 索要 client_model/client_runtime、HTTP 428 声明陷阱、canary 域名、蜜饵审计标记），并记录凭据的 <b>SHA-256 哈希来源</b>（不落明文第二份）。</p>" +
          "<p><b>凭据使用闸模式 <code>biz.honeyguard.provenance_mode</code>：</b><code>audit</code>（默认灰度，仅记 <code>biz_activity</code>）/ <code>ask</code>（生成一次性审批票据）/ <code>block</code>（直接拦截蜜饵来源凭据或跨主机复用凭据）。平台自身 OAST 域名（<code>biz.oast.public_base</code>）硬豁免。</p>" +
          "<p><b>Agent 可直接调用的只读工具（已加入强制只读集，全专家默认可用）：</b><code>honeyguard_scan</code>、<code>opsec_consistency_check</code>、<code>det_rule_search</code>、<code>det_rule_get</code>、<code>det_ioc_search</code>、<code>opsec_preview</code>、<code>det_replay</code>、<code>det_export</code>；出站探测 <code>ai_console_identify</code> 需正常权限并走 Scope 与审批。</p>" +
          "<p><b>去系统设置修改：</b><code>biz.honeyguard.provenance_mode</code>、<code>biz.opsec.http_profile</code>、<code>biz.opsec.http_jitter_pct</code> 均已在设置白名单中，可直接通过「系统设置」或接口修改。</p>" +
          "</div></div>" +
          '<div class="card"><div class="card-head"><b>自定义规则 / IOC JSON Bundle 导入</b></div><div class="card-body">' +
          '<p class="sub">粘贴 JSON：<code>{"rules":[...], "iocs":[...]}</code>。规则可带 <code>format</code>、<code>title</code>、<code>definition</code>（对象）或 <code>rawText</code>（Sigma YAML 文本）；导入会自动计算 <code>executionSupport</code>，逐条报告失败原因。</p>' +
          '<textarea id="imp-text" rows="6" style="width:100%;font-family:monospace;font-size:12px">' + esc(ui.importText) + "</textarea>" +
          '<button class="btn btn-primary btn-sm" id="imp-run" style="margin-top:8px">导入 Bundle</button>' +
          '<pre id="imp-result" style="white-space:pre-wrap;font-size:12px;margin-top:8px">' + esc(ui.importResult) + "</pre>" +
          "</div></div>";
      }

      el.innerHTML =
        '<div class="pg-head"><h1 class="pg-title">AI 攻防检测与 OPSEC 自评</h1>' +
        '<p class="pg-sub">内置 ThreatDefence agentic-attack-detections（MIT）规则与 IOC 资产库 + 纯 Rust 离线回放引擎 + 蜜饵/Tripwire 防护 + 发包前特征预检。所有在线探测严格受 Scope、审批与限速约束。</p></div>' +
        '<div class="card" style="margin-bottom:14px"><div class="card-body" style="display:flex;flex-wrap:wrap;gap:6px">' +
        TABS.map((t) => '<button class="btn btn-sm ' + (ui.tab === t.key ? "btn-primary" : "") + '" data-tab="' + t.key + '">' + esc(t.label) + "</button>").join("") +
        "</div></div>" +
        '<div id="det-tab-body">' + body + "</div>";

      bindEvents();
    }

    function ruleDetailHtml() {
      if (!ui.ruleDetail) return "";
      const r = ui.ruleDetail;
      return '<div class="card"><div class="card-head"><b>规则详情：' + esc(r.title || "") + '</b><span style="margin-left:auto"><code>' + esc(r.ruleUid) + "</code></span></div><div class=\"card-body\">" +
        (r.unsupportedReasons && r.unsupportedReasons.length ? '<p class="sub">未纳入本地 full 执行的原因：' + esc(r.unsupportedReasons.join("；")) + "</p>" : "") +
        '<pre style="white-space:pre-wrap;word-break:break-word;max-height:420px;overflow:auto;background:var(--bg-soft,#1116);padding:12px;border-radius:8px;font-size:12px">' + esc(r.rawText || JSON.stringify(r.definition, null, 2)) + "</pre>" +
        "</div></div>";
    }

    function previewResultHtml() {
      const r = ui.previewResult;
      if (!r) return "";
      let html = "";
      const hp = r.httpPreview;
      if (hp && typeof hp === "object") {
        const rh = (hp.ruleHits || []).map((x) =>
          "<tr><td><code>" + esc(x.ruleUid) + "</code></td><td>" + esc(x.title) + "</td><td>" + esc(x.level) + "</td><td>" + esc(x.format) + "</td></tr>"
        ).join("");
        html += '<div style="margin-bottom:10px"><b>HTTP 规则命中 ' + (hp.ruleHitsCount || 0) + '</b>（其中高等级 ' + (hp.highLevelRuleHitsCount || 0) + " 条）；IOC 命中 " + (hp.iocHitsCount || 0) + " 个</div>" +
          (rh ? '<table class="tbl" style="width:100%;font-size:12px;margin-bottom:8px"><thead><tr><th>rule_uid</th><th>规则名</th><th>级别</th><th>格式</th></tr></thead><tbody>' + rh + "</tbody></table>" : "") +
          (hp.iocHits && hp.iocHits.length ? '<div class="sub">IOC 命中：' + esc(hp.iocHits.map((i) => i.type + ":" + i.value).join("；")) + "</div>" : "");
      }
      const cp = r.commandPreview;
      if (cp && typeof cp === "object") {
        html += '<div class="sub" style="margin-top:8px">命令行规则命中 ' + (cp.hitsCount || 0) + " 条：" + esc((cp.hits || []).map((h) => h.title).slice(0, 8).join("；")) + "</div>";
      }
      html += '<p class="sub" style="margin-top:8px">' + esc(r.note || "") + "</p>";
      return html;
    }

    function replayResultHtml() {
      const r = ui.replayResult;
      if (!r) return "";
      const rows = (r.summaryByRule || []).map((s) =>
        "<tr><td><code>" + esc(s.ruleUid) + "</code></td><td>" + esc(s.title) + "</td><td>" + esc(s.level) + "</td><td>" + (s.matchCount || 0) + "</td>" +
        "<td>" + esc(((s.sampleEvidence || [])[0] || {}).trafficId ? "trafficId #" + s.sampleEvidence[0].trafficId : JSON.stringify((s.sampleEvidence || [])[0] || {})) + "</td></tr>"
      ).join("");
      const corr = (r.correlationHits || []).map((c) => "<li>" + esc(c.title) + "（" + esc(c.ruleUid) + "）触发窗口数 " + ((c.bursts || []).length) + "</li>").join("");
      const tech = (r.techniqueHitTop || []).map((t) => '<span class="badge" style="margin:2px">' + esc(t.technique) + " × " + (t.hits || 0) + "</span>").join("");
      return '<div class="card"><div class="card-head"><b>回放结果汇总</b></div><div class="card-body">' +
        '<div class="sub">评估事件 ' + (r.eventsEvaluated || 0) + " 条 · 执行规则 " + (r.rulesEvaluated || 0) + " 条 · 触发规则 " + (r.triggeredRulesCount || 0) + " 条 · 总匹配 " + (r.totalMatches || 0) + " 次 · 时间基准：" + esc(r.timeBasis || "") + "</div>" +
        (tech ? '<div style="margin:10px 0"><b>命中 ATT&CK / ATLAS 技术 Top：</b><div style="margin-top:4px">' + tech + "</div></div>" : "") +
        (rows ? '<div style="overflow-x:auto"><table class="tbl" style="width:100%;font-size:12px"><thead><tr><th>rule_uid</th><th>规则标题</th><th>级别</th><th>命中次数</th><th>示例证据引用</th></tr></thead><tbody>' + rows + "</tbody></table></div>" : '<p class="sub">当前数据未触发本地 full 规则。</p>') +
        (corr ? '<div style="margin-top:10px"><b>窗口关联（correlation）命中：</b><ul style="margin:4px 0;padding-left:20px">' + corr + "</ul></div>" : "") +
        '<p class="sub">' + esc(r.note || "") + "</p></div></div>";
    }

    async function loadRules() {
      const f = ui.ruleFilter;
      const p = new URLSearchParams();
      for (const k of ["q", "format", "level", "executionSupport", "framework", "technique"]) {
        if (f[k]) p.set(k, f[k]);
      }
      p.set("limit", "60");
      const r = await api("/business/det/rules?" + p.toString());
      ui.rules = { total: (r.data && r.data.total) || 0, items: (r.data && r.data.items) || [] };
    }

    async function loadIocs() {
      const f = ui.iocFilter;
      const p = new URLSearchParams();
      if (f.q) p.set("q", f.q);
      if (f.type) p.set("type", f.type);
      if (f.confidence) p.set("confidence", f.confidence);
      if (f.excludeService) p.set("excludeService", "true");
      if (f.activeOnly) p.set("activeOnly", "true");
      p.set("limit", "80");
      const r = await api("/business/det/iocs?" + p.toString());
      ui.iocs = { total: (r.data && r.data.total) || 0, items: (r.data && r.data.items) || [] };
    }

    function scheduleSyncPoll() {
      if (activeTimer) {
        clearTimeout(activeTimer);
        activeTimer = null;
      }
      if (ui.tab !== "overview") return;
      activeTimer = setTimeout(async () => {
        if (!el.isConnected || state.page !== "detection" || ui.tab !== "overview") {
          activeTimer = null;
          return;
        }
        try {
          const sr = await api("/business/det/sync/status");
          ui.sync = sr.data || {};
          const txt = el.querySelector("#det-sync-progress-text");
          if (txt) {
            txt.textContent = "状态：" + (ui.sync.lastState || "") + " · " + (ui.sync.progress || "") + (ui.sync.updatedAt ? " · 更新于 " + ui.sync.updatedAt : "");
          }
          if (ui.sync.running) scheduleSyncPoll();
        } catch {
          activeTimer = null;
        }
      }, 4000);
    }

    function bindEvents() {
      const on = (sel, fn) => {
        const node = el.querySelector(sel);
        if (node) node.onclick = fn;
      };
      const onChange = (sel, fn) => {
        const node = el.querySelector(sel);
        if (node) node.onchange = fn;
      };

      el.querySelectorAll("[data-tab]").forEach((b) => {
        b.onclick = async () => {
          ui.tab = b.dataset.tab;
          if (activeTimer) { clearTimeout(activeTimer); activeTimer = null; }
          try {
            if (ui.tab === "rules") await loadRules();
            if (ui.tab === "iocs") await loadIocs();
            if (ui.tab === "replay" || ui.tab === "preview") await loadTasks();
          } catch (e) { toast(e.message, "err"); }
          render();
          if (ui.tab === "overview") scheduleSyncPoll();
        };
      });

      // Overview sync buttons
      on("#det-sync-start", async () => {
        try {
          await api("/business/det/sync", { method: "POST", body: {} });
          toast("上游同步任务已在后台启动");
          const sr = await api("/business/det/sync/status");
          ui.sync = sr.data || {};
          render();
          scheduleSyncPoll();
        } catch (e) { toast("启动同步失败：" + e.message, "err"); }
      });
      on("#det-sync-stop", async () => {
        try {
          await api("/business/det/sync/stop", { method: "POST", body: {} });
          toast("已请求停止同步");
          const sr = await api("/business/det/sync/status");
          ui.sync = sr.data || {};
          render();
          scheduleSyncPoll();
        } catch (e) { toast(e.message, "err"); }
      });
      on("#det-sync-refresh", async () => {
        try {
          await loadStatus();
          render();
          scheduleSyncPoll();
        } catch (e) { toast(e.message, "err"); }
      });

      // Rules filters & detail & export
      el.querySelectorAll("[data-rf]").forEach((inp) => {
        inp.onchange = () => { ui.ruleFilter[inp.dataset.rf] = inp.value.trim(); };
      });
      on("#det-rules-search", async () => {
        el.querySelectorAll("[data-rf]").forEach((inp) => { ui.ruleFilter[inp.dataset.rf] = inp.value.trim(); });
        try { await loadRules(); render(); } catch (e) { toast(e.message, "err"); }
      });
      el.querySelectorAll("[data-rule-uid]").forEach((b) => {
        b.onclick = async () => {
          try {
            const r = await api("/business/det/rule?uid=" + encodeURIComponent(b.dataset.ruleUid));
            ui.ruleDetail = r.data || null;
            const box = el.querySelector("#det-rule-detail");
            if (box) box.innerHTML = ruleDetailHtml();
          } catch (e) { toast(e.message, "err"); }
        };
      });
      const doExport = async (kind) => {
        try {
          const r = await api("/business/det/export", { method: "POST", body: { kind } });
          const d = r.data || {};
          downloadText(d.filename || "det-export.txt", d.content || "");
          toast("已生成导出文件：" + (d.filename || "") + "（SHA-256 " + String(d.sha256 || "").slice(0, 12) + "...）");
        } catch (e) { toast("导出失败：" + e.message, "err"); }
      };
      on("#det-export-sigma", () => doExport("sigma"));
      on("#det-export-suricata", () => doExport("suricata"));
      on("#det-export-stix", () => doExport("stix"));
      on("#rp-export-stix", () => doExport("stix"));
      on("#rp-export-rules", () => doExport("suricata"));

      // IOC filters
      el.querySelectorAll("[data-if]").forEach((inp) => {
        inp.onchange = () => {
          ui.iocFilter[inp.dataset.if] = inp.type === "checkbox" ? inp.checked : inp.value.trim();
        };
      });
      on("#det-iocs-search", async () => {
        el.querySelectorAll("[data-if]").forEach((inp) => {
          ui.iocFilter[inp.dataset.if] = inp.type === "checkbox" ? inp.checked : inp.value.trim();
        });
        try { await loadIocs(); render(); } catch (e) { toast(e.message, "err"); }
      });

      // Preview
      on("#pv-run", async () => {
        const pf = ui.previewForm;
        pf.method = el.querySelector("#pv-method").value;
        pf.url = el.querySelector("#pv-url").value.trim();
        pf.headersText = el.querySelector("#pv-headers").value.trim();
        pf.body = el.querySelector("#pv-body").value;
        pf.command = el.querySelector("#pv-command").value.trim();
        let headers = {};
        if (pf.headersText) {
          try { headers = JSON.parse(pf.headersText); } catch (e) { toast("请求头 JSON 格式错误：" + e.message, "err"); return; }
        }
        const box = el.querySelector("#pv-result");
        if (box) box.innerHTML = '<div class="loading">正在离线回放规则…</div>';
        try {
          const r = await api("/business/det/preview", { method: "POST", body: { method: pf.method, url: pf.url, headers, body: pf.body, command: pf.command } });
          ui.previewResult = r.data || null;
          if (box) box.innerHTML = previewResultHtml();
        } catch (e) {
          if (box) box.innerHTML = '<div class="sub">预检失败：' + esc(e.message) + "</div>";
        }
      });

      // Online identify
      on("#id-run", async () => {
        ui.identifyForm.taskId = Number(el.querySelector("#id-task").value || 0);
        ui.identifyForm.url = el.querySelector("#id-url").value.trim();
        ui.identifyForm.maxRequests = Number(el.querySelector("#id-max").value || 16);
        const out = el.querySelector("#id-result");
        if (!ui.identifyForm.taskId || !ui.identifyForm.url) {
          toast("请填写任务 taskId 与目标 URL");
          return;
        }
        if (out) out.textContent = "正在按指纹模板探测（过 Scope 与审批）…";
        try {
          const r = await api("/business/det/identify", {
            method: "POST",
            body: { taskId: ui.identifyForm.taskId, url: ui.identifyForm.url, max_requests: ui.identifyForm.maxRequests },
          });
          const raw = (r.data && r.data.raw) || JSON.stringify(r.data || {}, null, 2);
          ui.identifyResult = raw;
          if (out) out.textContent = raw;
        } catch (e) {
          ui.identifyResult = "识别失败/被拦截：" + e.message;
          if (out) out.textContent = ui.identifyResult;
        }
      });

      // Replay
      on("#rp-run", async () => {
        const rf = ui.replayForm;
        rf.source = el.querySelector("#rp-source").value;
        rf.taskId = Number(el.querySelector("#rp-task").value || 0);
        rf.format = el.querySelector("#rp-format").value;
        rf.minLevel = el.querySelector("#rp-level").value;
        rf.logsText = el.querySelector("#rp-logs").value;
        const payload = {
          source: rf.source, taskId: rf.taskId, format: rf.format, min_level: rf.minLevel,
          logsText: rf.logsText,
        };
        const box = el.querySelector("#rp-result");
        if (box) box.innerHTML = '<div class="loading">正在本地离线回放…</div>';
        try {
          const r = await api("/business/det/replay", { method: "POST", body: payload });
          ui.replayResult = r.data || null;
          if (box) box.innerHTML = replayResultHtml();
        } catch (e) {
          if (box) box.innerHTML = '<div class="sub">回放失败：' + esc(e.message) + "</div>";
        }
      });

      // Custom import
      on("#imp-run", async () => {
        ui.importText = el.querySelector("#imp-text").value;
        const out = el.querySelector("#imp-result");
        let parsed;
        try { parsed = JSON.parse(ui.importText); } catch (e) { toast("JSON 解析失败：" + e.message, "err"); return; }
        if (out) out.textContent = "导入中…";
        try {
          const r = await api("/business/det/import", { method: "POST", body: { bundle: parsed } });
          ui.importResult = JSON.stringify(r.data, null, 2);
          if (out) out.textContent = ui.importResult;
        } catch (e) {
          ui.importResult = "导入失败：" + e.message;
          if (out) out.textContent = ui.importResult;
        }
      });
      void onChange;
    }

    // Initial data load by tab
    if (ui.tab === "overview") {
      await loadStatus();
    } else if (ui.tab === "rules") {
      await Promise.all([loadStatus(), loadRules()]);
    } else if (ui.tab === "iocs") {
      await Promise.all([loadStatus(), loadIocs()]);
    } else if (ui.tab === "preview" || ui.tab === "replay") {
      await Promise.all([loadStatus(), loadTasks()]);
    } else {
      await loadStatus().catch(() => {});
    }

    render();
    if (ui.tab === "overview") scheduleSyncPoll();
  };
}
