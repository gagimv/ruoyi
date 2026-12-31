// 指纹库工作台：与参考实现同款的来源统计、置信度分布、Top 组件、最近结果（fp_results）与规则浏览，
// 并补齐参考实现同款的手动扫描、FOFA/Quake 反查和自学习规则录入入口。
// 纯原生 ES Module，无构建依赖；所有 API 保持若依响应格式（`api()` 读取 `data`）。
// @ts-check

export function formatFpTime(ts) {
  if (ts == null || ts === "") return "-";
  const s = String(ts);
  if (/^\d{4}-\d{2}-\d{2}T/.test(s)) {
    return s.replace("T", " ").slice(0, 19);
  }
  return s.slice(0, 19) || "-";
}

export function confidenceBadgeCls(conf) {
  if (conf === "high") return "fp-badge fp-badge-high";
  if (conf === "medium") return "fp-badge fp-badge-med";
  return "fp-badge fp-badge-low";
}

export function sourceSummaryLines(bySource) {
  const b = bySource && typeof bySource === "object" ? bySource : {};
  return [
    ["default（内置）", Number(b.default) || 0],
    ["upstream（上游）", Number(b.upstream) || 0],
    ["learned（自学习）", Number(b.learned) || 0],
  ];
}

export function filterFpRows(rows, filter) {
  const list = Array.isArray(rows) ? rows : [];
  const f = filter || {};
  return list.filter((r) => {
    if (f.confidence && r.confidence !== f.confidence) return false;
    if (f.component && String(r.component || "").toLowerCase() !== String(f.component).toLowerCase()) return false;
    return true;
  });
}

const ICON_FP = '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-3px;margin-right:6px"><path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"/><path d="M14 13.12c0 2.38 0 6.38-1 8.88"/><path d="M17.29 21.02c.12-.6.43-2.3.5-3.02"/><path d="M2 12a10 10 0 0 1 18-6"/><path d="M2 16h.01"/><path d="M21.8 16c.2-2 .131-5.354 0-6"/><path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2"/><path d="M8.65 22c.42-.5.83-1.52 1.04-2.02"/><path d="M14 3.78A10 10 0 0 1 22 12"/></svg>';
const ICON_SHIELD = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" style="vertical-align:-2px;margin-right:4px"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>';
const ICON_DB = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" style="vertical-align:-2px;margin-right:4px"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 5c0 2.76-4 5-9 5s-9-2.24-9-5"/><path d="M3 5v14c0 2.76 4 5 9 5s9-2.24 9-5V5"/><path d="M3 12c0 2.76 4 5 9 5s9-2.24 9-5"/></svg>';

/**
 * @param {any} ctx app.js 注入的共享依赖
 */
export function registerFingerprintViews(ctx) {
  const { api, esc, toast, openModal, closeModal, hasPerm } = ctx;

  ctx.views.fingerprint = async function fingerprintView(el, params = {}) {
    const canEdit = !hasPerm || hasPerm("business:task:query") || hasPerm("business:asset:list");
    const initialTask = params && params.task ? String(params.task) : "";
    let state = {
      taskId: initialTask,
      confidence: "",
      component: "",
      st: null,
      rows: [],
      rulesBySource: {},
      rulesOpen: "",
      loading: false,
      updating: false,
      scanning: false,
      expQueue: null,
    };

    const querySuffix = () => (state.taskId ? `?task=${encodeURIComponent(state.taskId)}` : "");

    async function loadData() {
      state.loading = true;
      const qs = state.taskId ? `task=${encodeURIComponent(state.taskId)}&` : "";
      try {
        const [s, r] = await Promise.all([
          api("/business/fingerprint/status" + querySuffix()),
          api(`/business/fingerprint/results?${qs}limit=200`),
        ]);
        state.st = s.data || {};
        state.rows = (r.data && r.data.results) || [];
        state.expQueue = null;
      } catch (e) {
        toast("加载指纹库失败：" + e.message, "err");
      } finally {
        state.loading = false;
      }
      render();
    }

    async function loadRules(src) {
      try {
        const r = await api("/business/fingerprint/rules?source=" + encodeURIComponent(src));
        const d = r.data || {};
        state.rulesBySource[src] = Array.isArray(d.names) ? d.names : [];
        state.rulesOpen = src;
        renderRulesOnly();
      } catch (e) {
        toast("读取规则列表失败：" + e.message, "err");
      }
    }

    async function runUpstreamUpdate() {
      if (state.updating) return;
      state.updating = true;
      render();
      try {
        toast("正在从上游拉取指纹规则包，通常需要 10-60 秒…");
        const r = await api("/business/fingerprint/update", { method: "POST", body: {} });
        const d = r.data || {};
        if (d.ok) {
          toast(`上游更新完成，当前规则 ${d.loaded} 条（上游解析 ${d.upstreamRules ?? "-"} 条）`);
        } else {
          toast("上游更新失败：" + (d.error || "未知错误"), "err");
        }
      } catch (e) {
        toast("更新失败：" + e.message, "err");
      } finally {
        state.updating = false;
        await loadData();
      }
    }

    async function runManualScan() {
      if (state.scanning) return;
      const input = document.getElementById("fp-scan-url");
      const url = input ? input.value.trim() : "";
      if (!url) {
        toast("请先输入要扫描的目标 URL", "err");
        if (input) input.focus();
        return;
      }
      state.scanning = true;
      render();
      try {
        const body = { url, taskId: state.taskId ? Number(state.taskId) || 0 : 0 };
        const r = await api("/business/fingerprint/scan", { method: "POST", body });
        const d = r.data || {};
        toast(`扫描完成：命中 ${d.count || 0} 项指纹（high/medium ${d.highMediumCount || 0} 项）`);
        await loadData();
      } catch (e) {
        toast("扫描失败：" + e.message, "err");
      } finally {
        state.scanning = false;
        render();
      }
    }

    function openExternalLookupModal() {
      const html =
        '<div class="fp-modal-form">' +
        '<p class="fp-muted">通过 favicon mmh3、组件名或自定义测绘语法查询同源资产，命中后作为 <code>external</code> 来源写入下方识别结果表。</p>' +
        '<div class="fp-form-row"><label>查询类型</label><select id="fp-ex-mode"><option value="product">组件名（自动拼语法）</option><option value="favicon">favicon mmh3（自动拼语法）</option><option value="custom">自定义测绘语法</option></select></div>' +
        '<div class="fp-form-row" id="fp-ex-val-row"><label>组件名 / 值</label><input id="fp-ex-val" placeholder="例如 nginx 或 -123456789"/></div>' +
        '<div class="fp-form-row" id="fp-ex-custom-row" style="display:none"><label>自定义语法</label><input id="fp-ex-custom" placeholder="FOFA 原生语法（Quake 请用对应语法）"/></div>' +
        '<div class="fp-form-row"><label>引擎</label><select id="fp-ex-engine"><option value="auto">自动（已配置的引擎并行查）</option><option value="fofa">FOFA</option><option value="quake">Quake</option></select></div>' +
        '<div class="fp-form-row"><label>返回条数</label><input id="fp-ex-limit" type="number" min="1" max="50" value="20"/></div>' +
        '<div class="fp-modal-foot"><button type="button" class="btn" id="fp-ex-cancel">取消</button><button type="button" class="btn btn-primary" id="fp-ex-go">开始反查</button></div>' +
        "</div>";
      openModal("FOFA / Quake 外部反查", html, true);
      const q = (id) => document.querySelector("#modal-root #" + id);
      const modeSel = q("fp-ex-mode");
      if (modeSel) {
        modeSel.onchange = () => {
          const custom = modeSel.value === "custom";
          const cr = q("fp-ex-custom-row");
          const vr = q("fp-ex-val-row");
          if (cr) cr.style.display = custom ? "" : "none";
          if (vr) vr.style.display = custom ? "none" : "";
        };
      }
      q("fp-ex-cancel").onclick = () => closeModal();
      q("fp-ex-go").onclick = async () => {
        const mode = modeSel ? modeSel.value : "product";
        const val = (q("fp-ex-val")?.value || "").trim();
        const custom = (q("fp-ex-custom")?.value || "").trim();
        const body = {
          engine: q("fp-ex-engine")?.value || "auto",
          limit: Number(q("fp-ex-limit")?.value || 20) || 20,
          taskId: state.taskId ? Number(state.taskId) || 0 : 0,
        };
        if (mode === "custom") body.query = custom;
        else if (mode === "favicon") body.faviconMmh3 = Number(val) || 0;
        else body.product = val;
        if (!body.query && !body.faviconMmh3 && !body.product) {
          toast("请填写反查条件", "err");
          return;
        }
        const go = q("fp-ex-go");
        go.disabled = true;
        go.textContent = "查询中…";
        try {
          const r = await api("/business/fingerprint/lookup-external", { method: "POST", body });
          const d = r.data || {};
          if ((d.results || []).length === 0 && (d.errors || []).length) {
            toast("反查未返回结果：" + d.errors.join("；"), "err");
          } else {
            toast(`反查完成：获得 ${d.count || 0} 条同源记录`);
          }
          closeModal();
          await loadData();
        } catch (e) {
          toast("反查失败：" + e.message, "err");
          go.disabled = false;
          go.textContent = "开始反查";
        }
      };
    }

    function openLearnRuleModal() {
      const html =
        '<div class="fp-modal-form">' +
        '<p class="fp-muted">录入你在目标上确认过的组件特征。同名规则会以 <code>learned（自学习）</code> 优先级覆盖默认/上游同名规则。</p>' +
        '<div class="fp-form-row"><label>规则名称 *</label><input id="fp-lr-name" placeholder="如 自研网关指纹"/></div>' +
        '<div class="fp-form-row"><label>组件名 product</label><input id="fp-lr-product" placeholder="用于检索漏洞情报的组件标识，默认等于名称"/></div>' +
        '<div class="fp-form-row"><label>分类 category</label><input id="fp-lr-category" placeholder="如 cms / oa / middleware / custom" value="custom"/></div>' +
        '<div class="fp-form-row"><label>body 子串特征</label><input id="fp-lr-body" placeholder="响应正文包含的子串（多个用逗号分隔）"/></div>' +
        '<div class="fp-form-row"><label>响应头特征</label><input id="fp-lr-header" placeholder="如 X-Custom-Server: MyGateway （留空不填）"/></div>' +
        '<div class="fp-form-row"><label>title 正则</label><input id="fp-lr-title" placeholder="匹配 <title> 的正则（可选）"/></div>' +
        '<div class="fp-form-row"><label>version 正则</label><input id="fp-lr-ver" placeholder="从正文/响应头提取版本的正则（第 1 捕获组）"/></div>' +
        '<div class="fp-form-row"><label>favicon mmh3</label><input id="fp-lr-icon" placeholder="整数 hash（可选）"/></div>' +
        '<div class="fp-modal-foot"><button type="button" class="btn" id="fp-lr-cancel">取消</button><button type="button" class="btn btn-primary" id="fp-lr-save">保存并热加载</button></div>' +
        "</div>";
      openModal("新增自学习指纹规则", html, true);
      const q = (id) => document.querySelector("#modal-root #" + id);
      q("fp-lr-cancel").onclick = () => closeModal();
      q("fp-lr-save").onclick = async () => {
        const name = (q("fp-lr-name")?.value || "").trim();
        const bodyStr = (q("fp-lr-body")?.value || "").split(",").map((s) => s.trim()).filter(Boolean);
        const hRaw = (q("fp-lr-header")?.value || "").trim();
        const headers = {};
        if (hRaw.includes(":")) {
          const idx = hRaw.indexOf(":");
          headers[hRaw.slice(0, idx).trim()] = hRaw.slice(idx + 1).trim();
        }
        const iconStr = (q("fp-lr-icon")?.value || "").trim();
        const payload = {
          name,
          product: (q("fp-lr-product")?.value || "").trim(),
          category: (q("fp-lr-category")?.value || "custom").trim(),
          body: bodyStr,
          headers,
          title: (q("fp-lr-title")?.value || "").trim(),
          versionRegex: (q("fp-lr-ver")?.value || "").trim(),
        };
        if (iconStr) payload.faviconMmh3 = Number(iconStr) || 0;
        if (!name) { toast("请填写规则名称", "err"); return; }
        const save = q("fp-lr-save");
        save.disabled = true;
        save.textContent = "保存中…";
        try {
          const r = await api("/business/fingerprint/learn", { method: "POST", body: payload });
          toast((r.data && r.data.name ? `规则 ${r.data.name}` : "自学习规则") + " 已保存并热加载");
          closeModal();
          await loadData();
          if (state.rulesOpen) await loadRules(state.rulesOpen);
        } catch (e) {
          toast("保存失败：" + e.message, "err");
          save.disabled = false;
          save.textContent = "保存并热加载";
        }
      };
    }

    function renderRulesOnly() {
      const box = document.getElementById("fp-rules-content");
      if (!box) return;
      const entries = Object.entries(state.rulesBySource);
      if (!entries.length) {
        box.innerHTML = '<span class="fp-muted">点击上方来源按钮查看已加载的规则名称（最多展示前 300 个）。</span>';
        return;
      }
      box.innerHTML = entries
        .map(([src, names]) => {
          const arr = Array.isArray(names) ? names : [];
          return `<div class="fp-rule-block"><div class="fp-rule-head"><b>${esc(src)}（${arr.length}）</b></div><div class="fp-muted fp-wrap">${esc(arr.slice(0, 300).join("、")) || "（该来源下暂无规则）"}</div></div>`;
        })
        .join("");
      document.querySelectorAll("[data-fp-rules-src]").forEach((b) => {
        b.classList.toggle("btn-primary", b.getAttribute("data-fp-rules-src") === state.rulesOpen);
      });
    }

    function render() {
      if (!document.body.contains(el)) return;
      const st = state.st || {};
      const bySource = st.by_source || {};
      const conf = Array.isArray(st.by_confidence) ? st.by_confidence : [];
      const top = Array.isArray(st.top_components) ? st.top_components : [];
      const visibleRows = filterFpRows(state.rows, { confidence: state.confidence, component: state.component });
      const hasFilter = !!(state.confidence || state.component);

      const filterNote = hasFilter
        ? `<span class="fp-filter-tag">当前筛选：${state.component ? esc(state.component) + " " : ""}${state.confidence ? esc(state.confidence) : ""}（${visibleRows.length}/${state.rows.length}）<button type="button" class="fp-link" id="fp-clear-filter">清除</button></span>`
        : "";

      el.innerHTML =
        '<div class="fp-page">' +
          '<div class="fp-topbar">' +
            `<div class="fp-title">${ICON_FP}指纹库</div>` +
            '<div class="fp-actions">' +
              `<button type="button" class="btn btn-sm" id="fp-refresh"${state.loading ? " disabled" : ""}>⟳ 刷新</button>` +
              `<button type="button" class="btn btn-sm btn-primary" id="fp-update"${state.updating ? " disabled" : ""}>${state.updating ? "更新中…" : "⟳ 从上游更新规则"}</button>` +
            "</div>" +
          "</div>" +
          '<div class="fp-subbar">' +
            '<span class="fp-muted">结果范围：</span>' +
            `<input class="fp-input-sm" id="fp-task-input" value="${esc(state.taskId)}" placeholder="全部任务（留空）" inputmode="numeric"/>` +
            '<button type="button" class="btn btn-xs" id="fp-task-apply">按任务筛选</button>' +
            (state.taskId ? '<button type="button" class="btn btn-xs" id="fp-task-clear">全部任务</button>' : "") +
          "</div>" +
          '<div class="fp-kpi-grid">' +
            '<div class="card fp-kpi"><div class="fp-kpi-label">已加载规则</div><div class="fp-kpi-val">' + (st.loaded != null ? Number(st.loaded).toLocaleString("en-US") : "-") + "</div></div>" +
            '<div class="card fp-kpi"><div class="fp-kpi-label">来源分布</div><div class="fp-kpi-src">' +
              sourceSummaryLines(bySource).map(([label, n]) => `<div>${esc(label)}：${n}</div>`).join("") +
            "</div></div>" +
            '<div class="card fp-kpi"><div class="fp-kpi-label">识别结果总数</div><div class="fp-kpi-val">' + Number(st.results_total || 0).toLocaleString("en-US") + "</div></div>" +
            '<div class="card fp-kpi"><div class="fp-kpi-label">FOFA/Quake 反查</div><div class="fp-kpi-ext">' +
              `<span class="fp-badge ${st.external_ready ? "fp-badge-high" : "fp-badge-low"}">${st.external_ready ? "已就绪" : "未配置"}</span>` +
              '<div class="fp-ext-btns"><button type="button" class="fp-link" id="fp-ex-open">发起反查</button><span class="fp-muted"> · </span><button type="button" class="fp-link" id="fp-ext-cfg">凭据配置说明</button></div>' +
            "</div></div>" +
          "</div>" +

          '<div class="card fp-section">' +
            `<div class="fp-card-title">${ICON_SHIELD}置信度分布</div>` +
            '<div class="fp-card-sub">只有 high/medium 进入 EXP 队列</div>' +
            '<div class="fp-chips">' +
              (conf.length === 0
                ? '<span class="fp-muted">暂无识别结果</span>'
                : conf.map((c) => `<button type="button" class="fp-chip-btn ${state.confidence === c.confidence ? "active" : ""}" data-fp-conf="${esc(c.confidence)}"><span class="${confidenceBadgeCls(c.confidence)}">${esc(c.confidence)}: ${Number(c.count) || 0}</span></button>`).join("")) +
            "</div>" +
          "</div>" +

          '<div class="card fp-section">' +
            `<div class="fp-card-title">${ICON_DB}命中 Top 组件</div>` +
            '<div class="fp-chips">' +
              (top.length === 0
                ? '<span class="fp-muted">暂无</span>'
                : top.map((c) => `<button type="button" class="fp-chip-plain ${state.component === c.component ? "active" : ""}" data-fp-comp="${esc(c.component)}">${esc(c.component)} ×${Number(c.count) || 0}</button>`).join("")) +
            "</div>" +
          "</div>" +

          '<details class="card fp-section fp-details" id="fp-exp-fold">' +
            '<summary class="fp-summary">EXP 候选组件（high/medium） · 查看可直接进入 EXP 队列的组件与 CVE 情报关联</summary>' +
            '<div class="fp-exp-body" id="fp-exp-body">展开后加载…</div>' +
          "</details>" +

          '<div class="card fp-section">' +
            '<div class="fp-results-head"><div><div class="fp-card-title">最近指纹结果（fp_results）</div><div class="fp-card-sub">EXP 只从这里读 high/medium 组件</div></div>' +
            '<div class="fp-scan-bar"><input class="fp-input-sm fp-scan-input" id="fp-scan-url" placeholder="手动扫描目标 URL（须在授权范围内）"/>' +
            `<button type="button" class="btn btn-xs btn-primary" id="fp-scan-btn"${state.scanning ? " disabled" : ""}>${state.scanning ? "扫描中…" : "指纹扫描"}</button>` +
            '<button type="button" class="btn btn-xs" id="fp-learn-btn">＋ 自学习规则</button></div></div>' +
            '<div class="fp-filter-line">' + filterNote + "</div>" +
            '<div class="fp-table-wrap"><table class="fp-table"><thead><tr><th>目标</th><th>组件</th><th>版本</th><th>置信度</th><th>来源</th><th>时间</th></tr></thead><tbody>' +
              (visibleRows.length === 0
                ? '<tr><td colspan="6" class="fp-empty">' + (hasFilter ? "当前筛选条件下暂无结果（点「清除」恢复全部）" : "暂无数据（跑一次任务里的 http_request / http_probe 或上方「指纹扫描」后出现）") + "</td></tr>"
                : visibleRows.map((r) => {
                  const t = esc(r.target || "");
                  return `<tr>` +
                    `<td class="fp-td-target" title="${t}">${t}</td>` +
                    `<td>${esc(r.component || "")}</td>` +
                    `<td>${esc(r.version || "-") || "-"}</td>` +
                    `<td><span class="${confidenceBadgeCls(r.confidence)}">${esc(r.confidence || "-")}</span></td>` +
                    `<td>${esc(r.source || "")}</td>` +
                    `<td class="fp-td-time">${esc(formatFpTime(r.createdAt || r.created_at))}</td>` +
                  "</tr>";
                }).join("")) +
            "</tbody></table></div>" +
          "</div>" +

          '<div class="card fp-section">' +
            '<div class="fp-card-title">规则浏览</div>' +
            '<div class="fp-card-sub">按来源查看已加载规则名</div>' +
            '<div class="fp-chips" style="margin:6px 0 10px">' +
              `<button type="button" class="btn btn-xs" data-fp-rules-src="default">default</button>` +
              `<button type="button" class="btn btn-xs" data-fp-rules-src="upstream">upstream</button>` +
              `<button type="button" class="btn btn-xs" data-fp-rules-src="learned">learned</button>` +
            "</div>" +
            '<div id="fp-rules-content"></div>' +
          "</div>" +
        "</div>";

      bind();
      renderRulesOnly();
      if (state.expQueue) renderExpQueue();
    }

    function renderExpQueue() {
      const box = document.getElementById("fp-exp-body");
      if (!box || !state.expQueue) return;
      const items = state.expQueue.items || [];
      box.innerHTML = items.length
        ? '<div class="fp-exp-list">' + items.map((it) => `<div class="fp-exp-row"><div><b>${esc(it.component)}</b>${it.version ? ` <code>${esc(it.version)}</code>` : ""} <span class="fp-muted">· 覆盖目标 ${Number(it.targets) || 0} 个</span></div><div class="fp-muted">关联情报 ${Number(it.intelCount) || 0} 条 <button type="button" class="fp-link" data-fp-intel="${esc(it.component)}">查漏洞情报 →</button></div></div>`).join("") + "</div>"
        : '<div class="fp-muted">当前暂无 high/medium 组件。运行任务探测或手动「指纹扫描」后自动汇总到这里。</div>';
      box.querySelectorAll("[data-fp-intel]").forEach((b) => {
        b.onclick = () => {
          const kw = b.getAttribute("data-fp-intel") || "";
          location.hash = "#/vulnintel" + (kw ? "?q=" + encodeURIComponent(kw) : "");
        };
      });
    }

    async function loadExpQueue() {
      try {
        const r = await api("/business/fingerprint/exp-queue");
        state.expQueue = r.data || { items: [] };
        renderExpQueue();
      } catch (e) {
        const box = document.getElementById("fp-exp-body");
        if (box) box.textContent = "加载失败：" + e.message;
      }
    }

    function bind() {
      const on = (id, fn) => { const e = document.getElementById(id); if (e) e.onclick = fn; };
      on("fp-refresh", () => loadData());
      on("fp-update", () => runUpstreamUpdate());
      on("fp-task-apply", () => {
        const v = (document.getElementById("fp-task-input")?.value || "").trim();
        state.taskId = v;
        state.confidence = "";
        state.component = "";
        loadData();
      });
      on("fp-task-clear", () => {
        state.taskId = "";
        state.confidence = "";
        state.component = "";
        loadData();
      });
      const taskIn = document.getElementById("fp-task-input");
      if (taskIn) taskIn.onkeydown = (ev) => { if (ev.key === "Enter") { ev.preventDefault(); document.getElementById("fp-task-apply")?.click(); } };
      const scanIn = document.getElementById("fp-scan-url");
      if (scanIn) scanIn.onkeydown = (ev) => { if (ev.key === "Enter") { ev.preventDefault(); runManualScan(); } };
      on("fp-clear-filter", () => { state.confidence = ""; state.component = ""; render(); });
      on("fp-scan-btn", () => runManualScan());
      on("fp-learn-btn", () => openLearnRuleModal());
      on("fp-ex-open", () => {
        if (!state.st || !state.st.external_ready) {
          toast("尚未配置 FOFA / Quake 凭据，可点击「凭据配置说明」查看配置位置", "warn");
          return;
        }
        openExternalLookupModal();
      });
      on("fp-ext-cfg", () => {
        location.hash = "#/settings";
        toast("在系统配置中设置 biz.fingerprint.fofa_email + biz.fingerprint.fofa_api_key，或 biz.fingerprint.quake_token 后即可反查");
      });
      el.querySelectorAll("[data-fp-conf]").forEach((b) => {
        b.onclick = () => {
          const c = b.getAttribute("data-fp-conf") || "";
          state.confidence = state.confidence === c ? "" : c;
          render();
        };
      });
      el.querySelectorAll("[data-fp-comp]").forEach((b) => {
        b.onclick = () => {
          const c = b.getAttribute("data-fp-comp") || "";
          state.component = state.component === c ? "" : c;
          render();
        };
      });
      el.querySelectorAll("[data-fp-rules-src]").forEach((b) => {
        b.onclick = () => loadRules(b.getAttribute("data-fp-rules-src") || "");
      });
      const fold = document.getElementById("fp-exp-fold");
      if (fold) fold.addEventListener("toggle", () => { if (fold.open && !state.expQueue) loadExpQueue(); });
      void canEdit;
    }

    await loadData();
  };
}
