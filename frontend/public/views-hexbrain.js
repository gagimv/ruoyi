// HexBrain 情报库工作台 — 独立 ES Module（通过 ctx 注入共享依赖）。
// 全量资产：约 1.5 万 HackerOne 报告元数据与全文 write-up、绕过库段落与引用链、PayloadsAllTheThings 全主题、
// nuclei CVE 检测项（KEV/EPSS）、Chaos 子域清单与项目 logo；11 个只读工具交互调用 + 在线同步与数据导入。

export function registerHexBrainViews(ctx) {
  const { views, api, esc, badge, toast, state } = ctx;

  const TOOL_DEFS = [
    { name: "hexbrain_list_classes", label: "漏洞类别总览", group: "报告与规划", fields: [] },
    { name: "hexbrain_search_reports", label: "检索公开报告", group: "报告与规划", fields: ["query", "topic", "program", "min_severity", "status", "min_bounty", "sort", "limit", "offset", "search_writeups"] },
    { name: "hexbrain_get_report", label: "读取报告全文", group: "报告与规划", fields: ["id", "max_chars"] },
    { name: "hexbrain_get_testing_playbook", label: "漏洞类测试手册", group: "报告与规划", fields: ["topic", "program", "limit", "excerpt_chars"] },
    { name: "hexbrain_get_program_history", label: "项目披露历史", group: "报告与规划", fields: ["program", "limit"] },
    { name: "hexbrain_plan_tests", label: "功能点测试计划", group: "报告与规划", fields: ["feature", "program", "limit"] },
    { name: "hexbrain_find_bypasses", label: "防护绕过案例库", group: "绕过与 Payload", fields: ["protection", "blocked_by", "topic", "program", "limit", "excerpt_chars"] },
    { name: "hexbrain_find_payloads", label: "Payload 与技术库", group: "绕过与 Payload", fields: ["topic", "need", "limit", "excerpt_chars"] },
    { name: "hexbrain_find_cves", label: "技术栈 CVE 匹配", group: "CVE 与子域", fields: ["technologies", "only_exploited", "min_severity", "limit"] },
    { name: "hexbrain_get_cve", label: "CVE 检测详情", group: "CVE 与子域", fields: ["id_cve"] },
    { name: "hexbrain_get_attack_surface", label: "项目子域清单", group: "CVE 与子域", fields: ["program", "domain", "contains", "limit", "offset"] },
  ];

  const FIELD_META = {
    query: { label: "关键词（多词空格分隔）", placeholder: "oauth redirect_uri" },
    topic: { label: "漏洞类别或 weakness", placeholder: "SSRF / XSS / Access Control" },
    program: { label: "项目名（部分匹配）", placeholder: "Shopify" },
    min_severity: { label: "最低严重级别", type: "select", options: ["", "low", "medium", "high", "critical"] },
    status: { label: "关闭状态", type: "select", options: ["", "valid", "informative", "na", "duplicate", "spam"] },
    min_bounty: { label: "最低赏金 USD", type: "number", placeholder: "0" },
    sort: { label: "排序", type: "select", options: ["", "relevance", "votes", "bounty", "new"] },
    limit: { label: "条数 limit", type: "number", placeholder: "10" },
    offset: { label: "偏移 offset", type: "number", placeholder: "0" },
    search_writeups: { label: "同时检索全文正文", type: "checkbox" },
    id: { label: "HackerOne 报告编号 id", type: "number", placeholder: "341876" },
    max_chars: { label: "最大字符数", type: "number", placeholder: "15000" },
    excerpt_chars: { label: "摘录长度 excerpt_chars", type: "number", placeholder: "2200" },
    feature: { label: "眼前的功能/接口/技术", type: "text", placeholder: "profile picture upload" },
    protection: { label: "防护类型（可空）", type: "select", options: ["", "waf", "csp", "filter", "ssrf", "redirect", "2fa", "rate", "csrf", "cors", "access", "login", "verify", "upload", "path", "token", "sandbox", "fix", "other"] },
    blocked_by: { label: "被什么拦截（自然语言）", type: "text", placeholder: "filter strips script tags and on* handlers" },
    need: { label: "具体需求描述", type: "text", placeholder: "bypass localhost filter" },
    technologies: { label: "技术栈列表（逗号分隔）", type: "text", placeholder: "apache 2.4.49, nginx 1.18.0" },
    only_exploited: { label: "只看 KEV 在野利用", type: "checkbox" },
    domain: { label: "限定域名后缀", type: "text", placeholder: "example.com" },
    contains: { label: "主机名包含文本", type: "text", placeholder: "api / staging" },
    id_cve: { label: "CVE 编号", type: "text", placeholder: "CVE-2021-41773" },
  };

  const fmtNum = (n) => Number(n || 0).toLocaleString("en-US");
  const apiBase = () => {
    const w = /** @type {any} */ (window);
    return (w.RUOYI_API_BASE && String(w.RUOYI_API_BASE).trim()) || "/api";
  };

  views.hexbrain = async (el, params = {}) => {
    const ui = {
      tool: params.tool || "hexbrain_search_reports",
      lastResult: null,
      syncBusy: false,
      values: { limit: 10, min_severity: "", status: "", sort: "", program: params.program || "", query: params.query || "", protection: "", domain: "", contains: "", id_cve: "CVE-2021-41773", topic: "", need: "", blocked_by: "", feature: "", technologies: "apache 2.4.49", min_bounty: 0, offset: 0 },
    };

    const [stRes, progRes] = await Promise.all([
      api("/business/hexbrain/status"),
      api("/business/hexbrain/programs?limit=16").catch(() => ({ data: { programs: [] } })),
    ]);
    let st = stRes.data || {};
    let programs = (progRes.data && progRes.data.programs) || [];

    function statCard(label, val, sub) {
      return '<div class="stat"><div class="stat-label">' + esc(label) + '</div><div class="stat-num">' + esc(String(val)) + "</div>" +
        (sub ? '<div class="stat-sub">' + esc(sub) + "</div>" : "") + "</div>";
    }

    function renderShell() {
      const toolsByGroup = {};
      for (const t of TOOL_DEFS) {
        (toolsByGroup[t.group] = toolsByGroup[t.group] || []).push(t);
      }
      const toolBtnsHtml = Object.entries(toolsByGroup).map(([g, list]) =>
        '<div class="sub" style="margin:10px 0 6px;font-weight:600">' + esc(g) + "</div>" +
        list.map((t) =>
          '<button class="btn btn-sm ' + (ui.tool === t.name ? "btn-primary" : "") + '" style="width:100%;margin-bottom:5px;text-align:left" data-tool="' + esc(t.name) + '">' +
          esc(t.label) + ' <span style="opacity:.55;font-size:11px">' + esc(t.name.replace("hexbrain_", "")) + "</span></button>"
        ).join("")
      ).join("");

      const activeTool = TOOL_DEFS.find((t) => t.name === ui.tool) || TOOL_DEFS[0];
      const formHtml = activeTool.fields.length === 0
        ? '<p class="sub">该工具无参数，直接点击「调用工具」获取全库漏洞类别与统计。</p>'
        : '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:10px">' +
          activeTool.fields.map((f) => {
            const m = FIELD_META[f] || { label: f, type: "text", placeholder: "" };
            const v = ui.values[f] !== undefined ? ui.values[f] : "";
            if (m.type === "select") {
              return '<label class="field"><span>' + esc(m.label) + '</span><select data-f="' + esc(f) + '">' +
                m.options.map((o) => '<option value="' + esc(o) + '"' + (String(v) === String(o) ? " selected" : "") + ">" + esc(o || "（不限）") + "</option>").join("") + "</select></label>";
            }
            if (m.type === "checkbox") {
              return '<label class="field" style="flex-direction:row;align-items:center;gap:8px;margin-top:20px"><input type="checkbox" data-f="' + esc(f) + '"' + (v === true || v === "true" ? " checked" : "") + "/><span>" + esc(m.label) + "</span></label>";
            }
            return '<label class="field"><span>' + esc(m.label) + '</span><input type="' + (m.type || "text") + '" data-f="' + esc(f) + '" value="' + esc(String(v)) + '" placeholder="' + esc(m.placeholder || "") + '"/></label>';
          }).join("") + "</div>";

      const running = Array.isArray(st.runningTasks) ? st.runningTasks : [];
      const dp = st.details_progress && typeof st.details_progress === "object" ? st.details_progress : null;
      const syncBar =
        '<div class="card" style="margin-bottom:14px"><div class="card-body">' +
        '<div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:8px">' +
        '<b>在线数据同步</b>' +
        badge(st.detailsAutoEnabled ? "自动补齐全文已开启" : "自动补齐全文未开启", st.detailsAutoEnabled ? "st-running" : "st-paused") +
        (running.length ? badge("运行中: " + running.join(","), "tier") : "") +
        '<span class="sub" id="hb-sync-progress" style="margin-left:auto">全文进度：' + fmtNum(st.with_writeup) + " / " + fmtNum(st.reports) + "（" + (st.writeup_pct || 0) + "%）</span>" +
        "</div>" +
        '<div style="display:flex;flex-wrap:wrap;gap:6px">' +
        '<button class="btn btn-sm btn-primary" id="hb-auto-start">' + (st.detailsAutoEnabled ? "继续/重启后台全文同步" : "开启后台全文同步（自动补齐全部全文+logo）") + "</button>" +
        '<button class="btn btn-sm" id="hb-batch-one">手动拉取一批全文(20篇)</button>' +
        '<button class="btn btn-sm" id="hb-sync-stop">停止全文同步</button>' +
        '<button class="btn btn-sm" data-sync="index">补建绕过索引</button>' +
        '<button class="btn btn-sm" data-sync="payloads">在线更新 PATT</button>' +
        '<button class="btn btn-sm" data-sync="cves">在线更新 nuclei+KEV+EPSS</button>' +
        '<button class="btn btn-sm" data-sync="subdomains">在线同步 Chaos 子域</button>' +
        '<button class="btn btn-sm" data-sync="logos">下载项目 Logo</button>' +
        "</div>" +
        (dp ? '<div class="sub" style="margin-top:8px">全文同步动态：本批保存 ' + (dp.batchSaved || 0) + " 篇，剩余待抓 " + (dp.remaining || 0) + " 篇" +
          (dp.stoppedReason ? "（触发限速保护已暂停：" + esc(String(dp.stoppedReason)) + "）" : "") +
          " · 更新于 " + esc(String(dp.updatedAt || "")) + "</div>" : "") +
        "</div></div>";

      const progHtml = programs.slice(0, 12).map((p) => {
        const src = p.logoFile ? apiBase() + p.logoFile : "";
        const img = src
          ? '<img src="' + esc(src) + '" alt="" style="width:30px;height:30px;object-fit:contain;border-radius:6px;background:#fff;padding:2px" onerror="this.style.display=\'none\'"/>'
          : '<div style="width:30px;height:30px;border-radius:6px;background:var(--border,#333);display:flex;align-items:center;justify-content:center;font-size:13px">' + esc(String(p.name || "?").slice(0, 1)) + "</div>";
        return '<button class="card" style="padding:10px;display:flex;align-items:center;gap:10px;text-align:left;cursor:pointer" data-prog="' + esc(p.name) + '">' +
          img + '<div><div style="font-weight:600">' + esc(p.name) + '</div><div class="sub">' + fmtNum(p.reports) + " 报告 · " + fmtNum(p.subdomains) + " 子域</div></div></button>";
      }).join("");

      el.innerHTML =
        '<div class="pg-head"><h1 class="pg-title">HexBrain 情报库</h1>' +
        '<p class="pg-sub">全量公开报告元数据与全文 write-up、绕过库（WAF/CSP/2FA/补丁绕过段落与引用链）、PayloadsAllTheThings 64 主题 payload 库、nuclei CVE 检测项 + KEV + EPSS、Chaos 子域清单与 Logo——专家 Agent 已通过 hexbrain_* 工具直接参考学习。</p></div>' +
        '<div class="stats-grid" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:14px">' +
        statCard("公开报告元数据", fmtNum(st.reports), "目标全量约 1.5 万+") +
        statCard("已收录全文 write-up", fmtNum(st.with_writeup), "段落 " + fmtNum(st.sections)) +
        statCard("绕过报告数", fmtNum(st.bypass_reports), "17 类防护标签") +
        statCard("PATT 段落 / 主题", fmtNum(st.techniques) + " / 64", "PayloadsAllTheThings") +
        statCard("CVE 检测模板", fmtNum(st.cves_with_check), "CVE 库共 " + fmtNum(st.cves)) +
        statCard("KEV 在野利用", fmtNum(st.kev_exploited), "CISA KEV 全量") +
        statCard("公开子域名", fmtNum(st.subdomains_total), st.surface_programs + " 个项目") +
        statCard("已保存 Logo", fmtNum(st.logos_saved), "已知 URL " + fmtNum(st.logo_urls_known)) +
        "</div>" +
        syncBar +
        '<div class="card" style="margin-bottom:14px"><div class="card-head"><b>热门项目（点击查项目历史 / 子域 / Logo）</b>' +
        '<button class="btn btn-sm" id="hb-expert-shortcut" style="float:right">让 HexBrain 专家帮我分析</button></div>' +
        '<div class="card-body"><div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:10px">' + (progHtml || '<span class="sub">暂无项目</span>') + "</div></div></div>" +
        '<div style="display:grid;grid-template-columns:230px minmax(0,1fr);gap:14px;align-items:start">' +
        '<div class="card"><div class="card-body">' + toolBtnsHtml + "</div></div>" +
        '<div style="display:flex;flex-direction:column;gap:14px;min-width:0">' +
        '<div class="card"><div class="card-head"><b>' + esc(activeTool.label) + '</b><code style="font-size:12px;color:var(--muted)">' + esc(activeTool.name) + "</code></div>" +
        '<div class="card-body">' + formHtml +
        '<div style="margin-top:12px;display:flex;gap:8px;align-items:center"><button class="btn btn-primary" id="hb-run-tool">调用工具</button>' +
        '<span class="sub">专家 Agent 也可直接调用同名 hexbrain_* 领域工具</span></div>' +
        '<div id="hb-result" style="margin-top:14px"></div></div></div>' +
        '<div class="card"><div class="card-head"><b>外部数据批量导入（JSON Bundle）</b></div><div class="card-body">' +
        '<p class="sub">支持粘贴或选择包含 reports / techniques / cves / programAssets 的 JSON 文件（可使用 scripts/hexbrain_import.py 从原版 data/hexbrain.db 或公开源导出全量数据后直接导入）。</p>' +
        '<div style="display:flex;gap:8px;align-items:center;margin:8px 0"><input type="file" id="hb-import-file" accept=".json,application/json"/><button class="btn btn-sm btn-primary" id="hb-import-btn">导入 JSON</button></div>' +
        '<textarea id="hb-import-text" rows="3" style="width:100%;font-family:monospace;font-size:12px" placeholder="粘贴 JSON（可留空改选上方文件）"></textarea>' +
        '<div id="hb-import-result" class="sub" style="margin-top:6px"></div>' +
        "</div></div></div></div>";

      el.querySelectorAll("[data-tool]").forEach((b) => {
        b.onclick = () => { ui.tool = b.dataset.tool; ui.lastResult = null; renderShell(); };
      });

      const readForm = () => {
        const active = TOOL_DEFS.find((t) => t.name === ui.tool);
        const args = {};
        for (const f of active.fields) {
          const input = el.querySelector('[data-f="' + f + '"]');
          if (!input) continue;
          const v = input.type === "checkbox" ? input.checked : input.value.trim();
          ui.values[f] = v;
          if (v === "" || v === false) {
            if (input.type === "checkbox" && f === "search_writeups") continue;
            if (input.type === "checkbox") continue;
            if (v === "") continue;
          }
          if (f === "technologies") {
            args[f] = String(v).split(",").map((s) => s.trim()).filter(Boolean);
          } else if (input.type === "number") {
            args[f] = Number(v);
          } else {
            args[f] = v;
          }
        }
        if (active.name === "hexbrain_get_cve") {
          args.id = args.id_cve || ui.values.id_cve;
          delete args.id_cve;
        }
        return args;
      };

      const runTool = async (toolName, args) => {
        const box = el.querySelector("#hb-result");
        box.innerHTML = '<div class="loading">调用中…</div>';
        try {
          const r = await api("/business/hexbrain/tools/" + encodeURIComponent(toolName), { method: "POST", body: args });
          const d = r.data || {};
          let extraHtml = "";
          if (d.data && Array.isArray(d.data.reports) && d.data.reports.length) {
            extraHtml = '<div style="margin-bottom:10px"><b>报告快速跳转（点击读全文）：</b><div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:6px">' +
              d.data.reports.map((x) => '<button class="btn btn-sm" data-open-rid="' + x.id + '">#' + x.id + " " + esc(String(x.title || "").slice(0, 36)) + "</button>").join("") + "</div></div>";
          }
          box.innerHTML = extraHtml +
            '<div style="display:flex;gap:8px;margin-bottom:6px;align-items:center"><b>返回结果</b><button class="btn btn-sm" id="hb-copy-res" style="margin-left:auto">复制文本</button></div>' +
            '<pre style="white-space:pre-wrap;word-break:break-word;max-height:520px;overflow:auto;background:var(--bg-soft,#1116);padding:12px;border-radius:8px;font-size:13px;line-height:1.55">' + esc(d.text || JSON.stringify(d, null, 2)) + "</pre>";
          ui.lastText = d.text || "";
          const copyBtn = box.querySelector("#hb-copy-res");
          if (copyBtn) copyBtn.onclick = () => {
            if (navigator.clipboard) navigator.clipboard.writeText(ui.lastText || "").then(() => toast("已复制到剪贴板"));
          };
          box.querySelectorAll("[data-open-rid]").forEach((btn) => {
            btn.onclick = () => runTool("hexbrain_get_report", { id: Number(btn.dataset.openRid), max_chars: 20000 });
          });
        } catch (e) {
          box.innerHTML = '<div class="card error-card"><div class="card-body">调用失败：' + esc(e.message) + "</div></div>";
        }
      };

      el.querySelector("#hb-run-tool").onclick = () => runTool(ui.tool, readForm());

      el.querySelectorAll("[data-prog]").forEach((b) => {
        b.onclick = () => {
          ui.tool = "hexbrain_get_program_history";
          ui.values.program = b.dataset.prog;
          renderShell();
          runTool("hexbrain_get_program_history", { program: b.dataset.prog, limit: 8 });
        };
      });

      el.querySelector("#hb-expert-shortcut").onclick = () => {
        location.hash = "#/experts?key=hexbrain_analyst";
      };

      const doSync = async (kind, extra = {}) => {
        try {
          await api("/business/hexbrain/sync", { method: "POST", body: Object.assign({ kind }, extra) });
          toast("同步任务已在后台启动：" + kind);
          setTimeout(refreshStatus, 800);
        } catch (e) { toast("启动同步失败：" + e.message, "err"); }
      };
      el.querySelectorAll("[data-sync]").forEach((b) => { b.onclick = () => doSync(b.dataset.sync); });
      el.querySelector("#hb-auto-start").onclick = () => doSync("details", { autoResume: true, max: 80, gapMs: 1100 });
      el.querySelector("#hb-sync-stop").onclick = async () => {
        try { await api("/business/hexbrain/sync/stop", { method: "POST", body: { kind: "details" } }); toast("已请求停止全文同步"); setTimeout(refreshStatus, 800); }
        catch (e) { toast(e.message, "err"); }
      };
      el.querySelector("#hb-batch-one").onclick = async () => {
        const btn = el.querySelector("#hb-batch-one");
        btn.disabled = true; btn.textContent = "正在拉取 20 篇全文…";
        try {
          const r = await api("/business/hexbrain/sync/details-batch", { method: "POST", body: { max: 20, gapMs: 1100 } });
          const rr = r.data && r.data.result ? r.data.result : {};
          toast("本批完成：新增全文 " + (rr.saved || 0) + " 篇" + (rr.stoppedReason ? "（" + rr.stoppedReason + "）" : ""));
          await refreshStatus();
        } catch (e) { toast("拉取失败：" + e.message, "err"); }
        finally { btn.disabled = false; btn.textContent = "手动拉取一批全文(20篇)"; }
      };

      el.querySelector("#hb-import-btn").onclick = async () => {
        let rawText = el.querySelector("#hb-import-text").value.trim();
        const fileInput = el.querySelector("#hb-import-file");
        const box = el.querySelector("#hb-import-result");
        try {
          if (!rawText && fileInput.files && fileInput.files[0]) rawText = await fileInput.files[0].text();
          if (!rawText) { toast("请先粘贴 JSON 或选择文件"); return; }
          const parsed = JSON.parse(rawText);
          box.textContent = "导入中…";
          const r = await api("/business/hexbrain/import", { method: "POST", body: { bundle: parsed, replaceTechniques: false } });
          box.textContent = "导入成功：" + JSON.stringify(r.data);
          await refreshStatus();
        } catch (e) { box.textContent = "导入失败：" + e.message; }
      };

      if (ui.lastText) {
        el.querySelector("#hb-result").innerHTML = '<pre style="white-space:pre-wrap;max-height:520px;overflow:auto;background:var(--bg-soft,#1116);padding:12px;border-radius:8px">' + esc(ui.lastText) + "</pre>";
      }
    }

    async function refreshStatus() {
      try {
        const r = await api("/business/hexbrain/status");
        st = r.data || st;
        renderShell();
        startPageTimer(el);
      } catch (e) { /* ignore transient errors on timer */ }
    }

    renderShell();
    startPageTimer(el);
  };

  // 轮询生命周期跟随当前页面：进入 HexBrain 页即挂接，切走或容器卸载时自动清理。
  // 只做静默数字更新（不调用 renderShell 重绘表单），避免打断用户正在输入的检索词与参数。
  function startPageTimer(el) {
    if (!state || typeof setInterval !== "function") return;
    if (state.pageTimer) clearInterval(state.pageTimer);
    state.pageTimer = setInterval(() => {
      if (state.page !== "hexbrain" || !el.isConnected) {
        clearInterval(state.pageTimer);
        state.pageTimer = null;
        return;
      }
      api("/business/hexbrain/status").then((r) => {
        if (state.page !== "hexbrain" || !el.isConnected) return;
        const d = r.data || {};
        const nums = el.querySelectorAll(".stat-num");
        if (nums.length >= 2) {
          nums[1].textContent = fmtNum(d.with_writeup);
        }
        const prog = el.querySelector("#hb-sync-progress");
        if (prog) {
          prog.textContent = "全文进度：" + fmtNum(d.with_writeup) + " / " + fmtNum(d.reports) + "（" + (d.writeup_pct || 0) + "%）";
        }
      }).catch(() => {});
    }, 5000);
  }
}
