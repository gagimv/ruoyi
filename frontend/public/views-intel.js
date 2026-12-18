// LLM 通道池与情报知识库视图 — 从 app.js 拆分出的独立 ES Module（共享依赖通过 ctx 注入）。
export function registerIntelViews(ctx) {
  const { formatMessage, tf, shouldSubmitOnKey, $$, $, CHANNEL_LABEL, CHAT_SEND_MODE_OPTIONS, LOCALES, NAV, SEV_LABEL, STATUS_LABEL, api, apiMultipart, apiStream, applyTheme, badge, bindExchangeActions, chatSendModeHint, classifyArtifact, clearSession, closeModal, coverageGraphSvg, dataTable, downloadWithAuth, enterApp, esc, exchangeHtml, fmtSizeBytes, fmtTime, getChatSendMode, hasPerm, headersTable, loadCaptcha, lookup, mdLite, navigate, normalizeLang, openArtifactDataModal, openArtifactPreviewModal, openChangePasswordModal, openFindingDetail, openMfaModal, openModal, openProfileModal, openRevokeModal, openSearchModal, openTaskBatchCreate, openTaskQuickCreate, openTrafficExchangeModal, openWorkbench, parseHash, prettyBody, progressBar, registerAgentsViews, registerArtifactViewer, registerChatViews, registerFindingsViews, registerInfraViews, registerIntelViews, registerMonitorViews, registerSettingsViews, registerTrafficViews, renderShell, setChatSendMode, sevBadge, showLogin, state, statusBadge, subscribeChatSendMode, t, toast, tr, uiKey, views } = ctx;
views.llm = async (el) => {
  const [pool, recs, cost] = await Promise.all([api("/business/llm/pool/status"), api("/business/llm/records?limit=30"), api("/business/llm/cost-report?days=7").catch(() => ({ data: {} }))]);
  const d = pool.data || {};
  const profiles = d.profiles || [];
  const records = recs.data || [];
  const cr = cost.data || {};
  const ct = cr.totals || {};
  el.innerHTML =
    '<div class="card"><div class="card-head"><b>流式对话测试（SSE）</b><span class="hint">POST /business/llm/chat/stream：优先真实通道透传增量，无真实通道时 Mock 分片；受每日预算硬限制</span></div><div class="card-body">' +
    '<div class="form-row"><input id="lp-chat-prompt" placeholder="输入测试问题，例如：用一句话说明水平越权的验证要点" style="flex:1"/><button class="btn btn-primary btn-sm" id="lp-chat-send">流式发送</button></div>' +
    '<pre id="lp-chat-out" class="code" style="white-space:pre-wrap;min-height:40px"></pre></div></div>' +
    '<div class="card"><div class="card-head"><b>LLM 多通道池（优先级 + 轮询 + 重试 + 熔断冷却 + 配额）</b><div class="toolbar"><button class="btn btn-sm btn-primary" id="lp-test">连通性测试</button><button class="btn btn-sm" id="lp-quota">重置已用配额</button><button class="btn btn-sm" id="lp-reset">重置熔断/轮询</button></div></div><div class="card-body">' +
    '<div class="meta-row">' + badge("策略：" + (d.strategy || ""), "badge") + badge("调用 " + ((d.calls && d.calls.calls) || 0) + " 次 · 成功 " + ((d.calls && d.calls.success) || 0), "tier") + badge("累计 tokens " + ((d.calls && d.calls.totalTokens) || 0), "tier") + '</div><div id="lp-result"></div>' +
    dataTable(["ID", "名称", "模型", "Mock", "优先级", "配额（用/限）", "冷却", "可用"], profiles, (p) =>
      "<tr><td>" + p.profileId + "</td><td><b>" + esc(p.profileName) + '</b></td><td class="mono">' + esc(p.model) + "</td><td>" + (p.mock ? "是" : "否") + "</td><td>" + p.priority + "</td><td>" + p.quotaUsed + " / " + (p.quotaLimit || "∞") + "</td><td>" + (p.cooling ? "是" : "否") + "</td><td>" + badge(p.available ? "可用" : "不可用", p.available ? "st-completed" : "st-failed") + "</td></tr>",
    ) +
    '</div></div><div class="card"><div class="card-head"><b>LLM 调用记录</b></div><div class="card-body">' +
    dataTable(["ID", "任务", "Agent", "通道", "模型", "状态", "Tokens", "耗时ms", "时间"], records, (r) =>
      "<tr><td>" + r.callId + "</td><td>" + r.taskId + "</td><td>" + esc(r.agent) + "</td><td>" + esc(r.profileName) + '</td><td class="mono">' + esc(r.model) + "</td><td>" + badge(r.status, r.status === "success" ? "st-completed" : "st-failed") + "</td><td>" + r.totalTokens + "</td><td>" + r.latencyMs + '</td><td class="mono">' + esc(r.createTime) + "</td></tr>",
    ) +
    '</div></div><div class="card"><div class="card-head"><b>成本报表（最近 ' + (cr.days ?? 7) + ' 天）</b><span class="hint">按模型定价表统计 cost_usd</span></div><div class="card-body">' +
    '<div class="meta-row">' + badge("调用 " + (ct.calls ?? 0), "tier") + badge("Tokens " + (ct.tokens ?? 0), "tier") + badge("成本 $" + Number(ct.costUsd ?? 0).toFixed(4), "tier") + badge("Prompt " + (ct.promptTokens ?? 0), "tier") + badge("Completion " + (ct.completionTokens ?? 0), "tier") + "</div>" +
    '<div class="split"><div>' + dataTable(["日期", "调用", "成功", "Tokens", "成本 $"], cr.byDay || [], (x) => "<tr><td>" + esc(x.day) + "</td><td>" + x.calls + "</td><td>" + x.success + "</td><td>" + x.tokens + "</td><td>" + Number(x.costUsd || 0).toFixed(4) + "</td></tr>", "暂无按日数据") + "</div>" +
    '<div>' + dataTable(["模型", "调用", "Tokens", "成本 $"], cr.byModel || [], (x) => '<tr><td class="mono">' + esc(x.model) + "</td><td>" + x.calls + "</td><td>" + x.tokens + "</td><td>" + Number(x.costUsd || 0).toFixed(4) + "</td></tr>", "暂无按模型数据") + "</div></div>" +
    '<div class="split" style="margin-top:8px"><div>' + dataTable(["角色", "调用", "Tokens", "成本 $"], cr.byRole || [], (x) => "<tr><td>" + esc(x.role) + "</td><td>" + x.calls + "</td><td>" + x.tokens + "</td><td>" + Number(x.costUsd || 0).toFixed(4) + "</td></tr>", "暂无按角色数据") + "</div>" +
    '<div>' + dataTable(["任务", "调用", "Tokens", "成本 $"], cr.byTask || [], (x) => "<tr><td>#" + x.taskId + "</td><td>" + x.calls + "</td><td>" + x.tokens + "</td><td>" + Number(x.costUsd || 0).toFixed(4) + "</td></tr>", "暂无按任务数据") + "</div></div>" +
    "</div></div>";
  $("#lp-test").onclick = async () => {
    try {
      const r = await api("/business/llm/test", { method: "POST", body: {} });
      $("#lp-result").innerHTML = '<pre class="code">' + esc(JSON.stringify(r.data, null, 2)) + "</pre>";
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#lp-quota").onclick = async () => {
    const r = await api("/business/llm/quota/refresh", { method: "POST" });
    toast(r.msg);
    navigate("llm");
  };
  $("#lp-reset").onclick = async () => {
    await api("/business/llm/pool/reset", { method: "POST" });
    toast("通道池已重置");
    navigate("llm");
  };
  $("#lp-chat-send").onclick = async () => {
    const out = $("#lp-chat-out");
    const prompt = $("#lp-chat-prompt").value.trim();
    if (!prompt) return toast("请输入问题", "err");
    out.textContent = "";
    try {
      const resp = await fetch("/api/business/llm/chat/stream", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer " + state.token },
        body: JSON.stringify({ prompt }),
      });
      if (!resp.ok || !resp.body) {
        const t = await resp.text();
        out.textContent = t;
        return;
      }
      const reader = resp.body.getReader();
      const dec = new TextDecoder();
      let buf = "";
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        const parts = buf.split("\n\n");
        buf = parts.pop();
        for (const part of parts) {
          const lines = part.split("\n");
          let ev = "message";
          let data = "";
          for (const line of lines) {
            if (line.startsWith("event:")) ev = line.slice(6).trim();
            else if (line.startsWith("data:")) data += line.slice(5).trim();
          }
          if (!data) continue;
          try {
            const j = JSON.parse(data);
            if (ev === "usage") out.textContent += "\n\n[tokens] " + JSON.stringify(j);
            else if (ev === "error") out.textContent += "\n[error] " + (j.message || "");
            else out.textContent += j.delta || "";
          } catch (e) {}
        }
      }
    } catch (e) {
      out.textContent = "请求失败：" + e.message;
    }
  };
};

views.intel = async (el) => {
  const [st, intel, kb, kbs, kbf] = await Promise.all([
    api("/business/vulnintel/status"),
    api("/business/vulnintel/list?pageSize=30"),
    api("/business/knowledge/list"),
    api("/business/knowledge/stats"),
    api("/business/knowledge/facets"),
  ]);
  const s = st.data || {};
  const cfg = s.config || {};
  const cnt = s.counts || {};
  const irows = intel.data || [];
  const krows = kb.data || [];
  const ks = kbs.data || {};
  const facets = (kbf.data && kbf.data.facets) || [];
  el.innerHTML =
    '<div class="card"><div class="card-head"><b>漏洞情报运营</b><span class="hint">NVD / KEV / GHSA + EPSS / PoC / nuclei 模板</span><button class="btn btn-sm btn-primary" id="vi-sync">同步内置情报</button></div><div class="card-body">' +
    '<div class="meta-row">' + badge("CVE " + (cnt.cves ?? 0), "tier") + badge("KEV " + (cnt.kev ?? 0), "tier") + badge("GHSA " + (cnt.ghsa ?? 0), "tier") + badge("PoC " + (cnt.pocs ?? 0), "tier") + badge("EPSS 已评分 " + (cnt.epssScored ?? 0), "tier") + badge("nuclei 模板 " + (cnt.nucleiTemplates ?? 0), "tier") + (s.cancelling ? badge("取消信号已置位", "st-failed") : "") + "</div>" +
    '<div class="form-row" style="margin:8px 0"><label>启用<select id="vi-en"><option value="true"' + (cfg.enabled ? " selected" : "") + '>开启</option><option value="false"' + (cfg.enabled ? "" : " selected") + '>关闭</option></select></label><label>PoC 同步<select id="vi-poc"><option value="false"' + (cfg.poc_enabled ? "" : " selected") + '>关闭</option><option value="true"' + (cfg.poc_enabled ? " selected" : "") + '>开启</option></select></label><label>EPSS 同步<select id="vi-epss-en"><option value="false"' + (cfg.epss_enabled ? "" : " selected") + '>关闭</option><option value="true"' + (cfg.epss_enabled ? " selected" : "") + '>开启</option></select></label><label>回填天数<input id="vi-backfill" value="' + esc(cfg.backfill_days ?? 0) + '"/></label><label>最长运行(分)<input id="vi-maxmin" value="' + esc(cfg.max_runtime_minutes ?? 30) + '"/></label></div>' +
    '<div class="form-row" style="margin:8px 0"><label>NVD API Key<input id="vi-nvd" placeholder="' + (cfg.nvd_api_key_set ? "已配置（留空保持）" : "未配置") + '"/></label><label>GitHub Token<input id="vi-gh" placeholder="' + (cfg.github_token_set ? "已配置（留空保持）" : "未配置") + '"/></label><label>代理<input id="vi-proxy" value="' + esc(cfg.proxy || "") + '" placeholder="http://127.0.0.1:7890"/></label></div>' +
    '<div class="ops"><button class="btn btn-primary btn-sm" id="vi-cfg-save">保存情报配置</button><button class="btn btn-sm" id="vi-cancel">取消同步</button><select id="vi-probe-src"><option value="nvd">nvd</option><option value="kev">kev</option><option value="ghsa">ghsa</option></select><button class="btn btn-sm" id="vi-probe">探测连通性</button></div>' +
    '<div id="vi-probe-out"></div>' +
    '<div class="form-grid" style="margin-top:10px"><input id="vi-epss" placeholder="EPSS URL（CSV/JSON）或直接粘贴 JSON entries"/><button class="btn btn-sm" id="vi-epss-go">导入 EPSS</button></div>' +
    '<div class="form-grid" style="margin-top:6px"><input id="vi-pocs" placeholder="PoC 情报 URL 或 JSON entries"/><button class="btn btn-sm" id="vi-pocs-go">导入 PoC</button></div>' +
    '<div class="form-grid" style="margin-top:6px"><input id="vi-nuclei" placeholder="nuclei 模板目录（可空=data/nuclei-templates）"/><button class="btn btn-sm" id="vi-nuclei-go">同步 nuclei 模板</button></div>' +
    "</div></div>" +
    '<div class="split"><div class="card"><div class="card-head"><b>漏洞情报（' + irows.length + '）</b></div><div class="card-body">' +
    dataTable(["CVE", "标题", "等级", "来源", "EPSS", "GHSA", "PoC"], irows, (i) => '<tr><td class="mono">' + esc(i.cve) + "</td><td>" + esc(i.title) + "</td><td>" + sevBadge(i.severity) + "</td><td>" + esc(i.source) + "</td><td>" + ((i.epss ?? 0) > 0 ? Number(i.epss).toFixed(3) : "-") + '</td><td class="mono">' + esc(i.ghsa || "") + "</td><td>" + (i.pocAvailable ? badge("有", "st-completed") : badge("无", "tier")) + "</td></tr>") +
    '</div></div><div class="card"><div class="card-head"><b>知识库（' + krows.length + '）</b><span class="hint">总计 ' + (ks.total ?? 0) + " · 覆盖任务 " + (ks.tasksCovered ?? 0) + " · 检索 " + (ks.retrievalCount ?? 0) + " 次</span></div><div class=\"card-body\">" +
    '<div class="meta-row" style="margin-bottom:8px">' + ((ks.bySource || []).map((x) => badge(x.name + " " + x.count, "tier")).join(" ")) + "</div>" +
    '<div class="meta-row" style="margin-bottom:8px">' + (facets.length ? facets.slice(0, 20).map((f) => badge("#" + f.tag + " " + f.count, "badge")).join(" ") : '<span class="sub">暂无标签分面</span>') + "</div>" +
    '<div class="form-grid" style="margin-bottom:8px"><input id="kb-q" placeholder="全文检索（标题 / 内容 / 标签）"/><button class="btn btn-sm btn-primary" id="kb-search">检索</button></div><div id="kb-search-out"></div>' +
    '<div class="form-grid" style="margin-bottom:10px"><input id="kb-title" placeholder="标题"/><input id="kb-tags" placeholder="标签（逗号分隔）"/><button class="btn btn-primary" id="kb-add">新增</button></div>' +
    '<textarea id="kb-content" rows="2" placeholder="内容…"></textarea><div style="margin:8px 0 12px"></div>' +
    dataTable(["ID", "标题", "标签", "来源", "时间", "操作"], krows, (k) => "<tr><td>" + k.knowledgeId + "</td><td><b>" + esc(k.title) + "</b></td><td>" + esc(k.tags) + "</td><td>" + esc(k.source) + '</td><td class="mono">' + esc(k.createTime) + '</td><td class="ops"><button class="btn btn-sm" data-kbedit="' + k.knowledgeId + '">编辑</button><button class="btn btn-sm btn-danger" data-kbdel="' + k.knowledgeId + '">删除</button></td></tr>') +
    "</div></div></div>";
  const reload = () => navigate("intel");
  $("#vi-sync").onclick = async () => {
    try {
      const r = await api("/business/vulnintel/sync", { method: "POST", body: {} });
      toast(r.msg);
      reload();
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#vi-cfg-save").onclick = async () => {
    try {
      const items = {
        enabled: $("#vi-en").value,
        poc_enabled: $("#vi-poc").value,
        epss_enabled: $("#vi-epss-en").value,
        backfill_days: Number($("#vi-backfill").value) || 0,
        max_runtime_minutes: Number($("#vi-maxmin").value) || 30,
        proxy: $("#vi-proxy").value.trim(),
      };
      if ($("#vi-nvd").value.trim()) items.nvd_api_key = $("#vi-nvd").value.trim();
      if ($("#vi-gh").value.trim()) items.github_token = $("#vi-gh").value.trim();
      const r = await api("/business/vulnintel/config", { method: "PUT", body: { items } });
      toast(r.msg || "情报配置已保存");
      reload();
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#vi-cancel").onclick = async () => {
    try {
      const r = await api("/business/vulnintel/sync/cancel", { method: "POST" });
      toast(r.msg || "已发送取消信号");
      reload();
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#vi-probe").onclick = async () => {
    try {
      $("#vi-probe-out").innerHTML = '<div class="loading">探测中…</div>';
      const r = await api("/business/vulnintel/probe", { method: "POST", body: { source: $("#vi-probe-src").value } });
      const d = r.data || {};
      $("#vi-probe-out").innerHTML = '<div class="meta-row">' + badge(d.ok ? "可达" : "不可达", d.ok ? "st-completed" : "st-failed") + badge("HTTP " + (d.statusCode ?? "-"), "tier") + badge("耗时 " + (d.latencyMs ?? 0) + "ms", "tier") + "</div>" + (d.error ? '<pre class="code">' + esc(d.error) + "</pre>" : "");
    } catch (e) {
      $("#vi-probe-out").innerHTML = '<div class="banner banner-warn">' + esc(e.message) + "</div>";
    }
  };
  const importJsonOrUrl = async (inputId, path) => {
    const raw = $("#" + inputId).value.trim();
    if (!raw) return toast("请输入 URL 或 JSON 数组", "err");
    let body;
    if (raw.startsWith("[") || raw.startsWith("{")) {
      try {
        const parsed = JSON.parse(raw);
        body = { entries: Array.isArray(parsed) ? parsed : parsed.entries || [] };
      } catch {
        return toast("JSON 解析失败", "err");
      }
    } else {
      body = { url: raw };
    }
    try {
      const r = await api(path, { method: "POST", body });
      toast(r.msg || "导入完成");
      reload();
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#vi-epss-go").onclick = () => importJsonOrUrl("vi-epss", "/business/vulnintel/epss/import");
  $("#vi-pocs-go").onclick = () => importJsonOrUrl("vi-pocs", "/business/vulnintel/pocs/import");
  $("#vi-nuclei-go").onclick = async () => {
    try {
      const r = await api("/business/vulnintel/nuclei/sync", { method: "POST", body: { dir: $("#vi-nuclei").value.trim() } });
      if (r.data && r.data.configured === false) {
        toast(r.data.error || "目录不存在", "err");
      } else {
        toast(r.msg || "同步完成");
      }
      reload();
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#kb-add").onclick = async () => {
    try {
      await api("/business/knowledge", { method: "POST", body: { title: $("#kb-title").value.trim(), content: $("#kb-content").value, tags: $("#kb-tags").value.trim() } });
      toast("知识已保存");
      reload();
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#kb-search").onclick = async () => {
    try {
      const q = $("#kb-q").value.trim();
      if (!q) return toast("请输入检索关键词", "err");
      const r = await api("/business/knowledge/search?q=" + encodeURIComponent(q) + "&limit=20");
      const dd = r.data || {};
      $("#kb-search-out").innerHTML = '<div class="meta-row" style="margin-bottom:6px">' + badge("命中 " + (dd.hits ?? 0), "tier") + '</div>' + dataTable(["ID", "标题", "标签", "得分", "内容片段"], dd.rows || [], (x) => "<tr><td>" + x.knowledgeId + "</td><td><b>" + esc(x.title) + "</b></td><td>" + esc(x.tags) + "</td><td>" + (x.score ?? 0) + '</td><td class="sub">' + esc((x.content || "").slice(0, 120)) + "</td></tr>", "无匹配知识");
    } catch (e) { toast(e.message, "err"); }
  };
  el.onclick = async (ev) => {
    const btn = ev.target.closest("button");
    if (!btn) return;
    const d = btn.dataset;
    try {
      if (d.kbedit) {
        const k = krows.find((x) => String(x.knowledgeId) === d.kbedit);
        if (!k) return;
        const title = prompt("标题", k.title || "");
        if (title === null) return;
        const tags = prompt("标签（逗号分隔）", k.tags || "");
        if (tags === null) return;
        const content = prompt("内容", k.content || "");
        if (content === null) return;
        await api("/business/knowledge", { method: "PUT", body: { knowledgeId: k.knowledgeId, title: title.trim(), tags: tags.trim(), content } });
        toast("知识已更新");
        reload();
      } else if (d.kbdel) {
        if (!confirm("确认删除该知识条目？")) return;
        await api("/business/knowledge/" + d.kbdel, { method: "DELETE" });
        toast("已删除");
        reload();
      }
    } catch (e) { toast(e.message, "err"); }
  };
};
}
