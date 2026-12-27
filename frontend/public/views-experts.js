// 专家 Agent 可见与调用中心 — 独立 ES Module。
// 展示全部专家的实际生效工具集（与运行期契约门禁同源）、HexBrain 情报工具覆盖、路由关键词、
// 直调开放开关、点对点调用面板（HTTP 接口）与调用历史审计。

export function registerExpertCenterViews(ctx) {
  const { views, api, esc, badge, toast, state } = ctx;

  const fmtNum = (n) => Number(n || 0).toLocaleString("en-US");

  views.experts = async (el, params = {}) => {
    const ui = {
      q: "",
      source: "all",
      selected: params.key || "hexbrain_bypass",
      taskId: params.task ? Number(params.task) : 0,
      maxTurns: 6,
      timeoutSecs: 180,
    };

    const [expRes, taskRes] = await Promise.all([
      api("/business/experts?includeDisabled=true"),
      api("/business/task/list?pageNum=1&pageSize=200").catch(() => ({ rows: [] })),
    ]);
    let experts = (expRes.data && expRes.data.items) || [];
    let tasks = taskRes.rows || (taskRes.data && taskRes.data.rows) || [];
    if (!tasks.length) {
      try {
        const t2 = await api("/business/task/list?pageSize=200");
        tasks = t2.rows || [];
      } catch { tasks = []; }
    }
    if (!ui.taskId && tasks.length) ui.taskId = tasks[0].taskId;
    if (!experts.some((e) => e.agentKey === ui.selected) && experts.length) ui.selected = experts[0].agentKey;

    const selectedExpert = () => experts.find((e) => e.agentKey === ui.selected) || experts[0];

    function render() {
      const filtered = experts.filter((e) => {
        if (ui.source === "hexbrain" && e.source !== "hexbrain") return false;
        if (ui.source === "platform" && e.source === "hexbrain") return false;
        if (ui.q) {
          const hay = [e.agentKey, e.agentName, e.description, (e.routeKeywords || []).join(" ")].join(" ").toLowerCase();
          if (!hay.includes(ui.q.toLowerCase())) return false;
        }
        return true;
      });
      const canCount = experts.filter((e) => e.canInvoke).length;
      const totalInv = experts.reduce((s, e) => s + Number(e.invocationsTotal || 0), 0);
      const sel = selectedExpert();

      const cards = filtered.map((e) => {
        const isSel = sel && e.agentKey === sel.agentKey;
        const srcBadge = e.source === "hexbrain" ? badge("HexBrain 专家", "st-running") : badge("平台专家", "tier");
        const stBadge = e.enabled ? (e.canInvoke ? badge("启用·可直调", "st-completed") : badge("启用·仅派单", "st-paused")) : badge("已停用", "st-failed");
        const kw = (e.routeKeywords || []).slice(0, 6).map((k) => '<span class="badge" style="margin:2px">' + esc(k) + "</span>").join("");
        return '<div class="card" style="margin-bottom:10px;border-color:' + (isSel ? "var(--primary,#4f8cff)" : "transparent") + '">' +
          '<div class="card-body">' +
          '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">' +
          '<b style="font-size:15px">' + esc(e.agentName || e.agentKey) + '</b><code style="color:var(--muted)">' + esc(e.agentKey) + "</code>" +
          srcBadge + stBadge + (e.specificHarnessLineage ? badge("专属 Harness 谱系", "tier") : "") +
          "</div>" +
          '<p class="sub" style="margin:8px 0">' + esc(e.description || "（无描述）") + "</p>" +
          '<div class="sub" style="margin-bottom:6px">实际生效工具 <b>' + (e.effectiveToolCount || 0) + '</b> 个（Schema 下发 ' + (e.schemaToolCount || 0) + " 个）· 可见 HexBrain 工具 <b>" + (e.hexbrainToolsCount || 0) + '/11</b> · call_expert ' +
          (e.hasCallExpertTool ? "可用" : "未开") + ' · 历史调用 ' + fmtNum(e.invocationsTotal) + " 次</div>" +
          (kw ? '<div style="margin-bottom:8px">' + kw + "</div>" : "") +
          '<div style="display:flex;gap:6px;flex-wrap:wrap">' +
          '<button class="btn btn-sm btn-primary" data-pick="' + esc(e.agentKey) + '">在右侧调用</button>' +
          '<button class="btn btn-sm" data-toggle-inv="' + esc(e.agentKey) + '" data-val="' + (e.invokeExpose ? "0" : "1") + '">' + (e.invokeExpose ? "关闭直调" : "开放直调") + "</button>" +
          '<button class="btn btn-sm" data-goto-agents="' + esc(e.agentKey) + '">工作台配置</button>' +
          '<button class="btn btn-sm" data-rsi="' + esc(e.agentKey) + '">RSI 自进化</button>' +
          "</div></div></div>";
      }).join("");

      const taskOptions = tasks.length
        ? tasks.map((t) => '<option value="' + t.taskId + '"' + (Number(ui.taskId) === Number(t.taskId) ? " selected" : "") + ">#" + t.taskId + " " + esc(t.taskName || t.name || "") + " (" + esc(t.target || "") + ")</option>").join("")
        : '<option value="0">（请先在「任务」页创建任务）</option>';

      el.innerHTML =
        '<div class="pg-head"><h1 class="pg-title">专家 Agent 调用中心</h1>' +
        '<p class="pg-sub">可见与调用四通道贯通：本面板 / Agent 工作台卡片、Planner 的 @专家key 与 route_keywords 自动路由、Agent 内部 list_experts / call_expert 工具、外部 HTTP 与 MCP（ruoyi_list_experts / ruoyi_call_expert）。所有专家执行严格继承任务 Scope、审批与工具白名单。</p></div>' +
        '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:14px">' +
        '<div class="stat"><div class="stat-label">专家总数</div><div class="stat-num">' + experts.length + '</div></div>' +
        '<div class="stat"><div class="stat-label">开放点对点直调</div><div class="stat-num">' + canCount + '</div></div>' +
        '<div class="stat"><div class="stat-label">HexBrain 情报专家</div><div class="stat-num">' + experts.filter((e) => e.source === "hexbrain").length + '</div></div>' +
        '<div class="stat"><div class="stat-label">累计专家调用</div><div class="stat-num">' + fmtNum(totalInv) + "</div></div></div>" +
        '<div style="display:grid;grid-template-columns:minmax(0,1.35fr) minmax(360px,1fr);gap:14px;align-items:start">' +
        '<div>' +
        '<div class="card" style="margin-bottom:12px"><div class="card-body" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">' +
        '<input id="ex-q" placeholder="搜索专家 key / 名称 / 描述 / 关键词" value="' + esc(ui.q) + '" style="flex:1;min-width:180px"/>' +
        '<select id="ex-src"><option value="all"' + (ui.source === "all" ? " selected" : "") + '>全部来源</option><option value="hexbrain"' + (ui.source === "hexbrain" ? " selected" : "") + '>仅 HexBrain 专家</option><option value="platform"' + (ui.source === "platform" ? " selected" : "") + '>仅平台专家</option></select>' +
        '<button class="btn btn-sm" id="ex-refresh">刷新</button></div></div>' +
        (cards || '<div class="card"><div class="card-body sub">无匹配专家</div></div>') +
        "</div>" +
        '<div class="card" style="position:sticky;top:12px"><div class="card-head"><b>点对点调用专家</b></div><div class="card-body">' +
        '<label class="field"><span>目标专家</span><select id="inv-agent">' +
        experts.map((e) => '<option value="' + esc(e.agentKey) + '"' + (sel && e.agentKey === sel.agentKey ? " selected" : "") + ">" + esc(e.agentName || e.agentKey) + " (" + esc(e.agentKey) + ")</option>").join("") +
        "</select></label>" +
        '<label class="field"><span>执行上下文任务（继承其 Scope / RoE）</span><select id="inv-task">' + taskOptions + "</select></label>" +
        '<label class="field"><span>专家指令 instruction</span><textarea id="inv-inst" rows="3" style="width:100%" placeholder="例如：帮我检索 WAF 过滤 script 标签与 on* 事件时的真实绕过段落，给出 3 个可用变体"></textarea></label>' +
        '<label class="field"><span>补充上下文 context（可选）</span><textarea id="inv-ctx" rows="2" style="width:100%" placeholder="粘贴相关响应片段、被拦截 payload、指纹信息等"></textarea></label>' +
        '<div style="display:grid;grid-template-columns:1fr 1fr;gap:10px">' +
        '<label class="field"><span>最大回合 maxTurns</span><input type="number" id="inv-mt" min="1" max="16" value="' + ui.maxTurns + '"/></label>' +
        '<label class="field"><span>超时秒数 timeoutSecs</span><input type="number" id="inv-ts" min="15" max="600" value="' + ui.timeoutSecs + '"/></label>' +
        "</div>" +
        '<button class="btn btn-primary" id="inv-run" style="width:100%;margin-top:8px">调用专家</button>' +
        '<div id="inv-result" style="margin-top:12px"></div>' +
        '<div id="inv-history" style="margin-top:14px"></div>' +
        "</div></div></div>";

      const bindSearch = () => {
        ui.q = el.querySelector("#ex-q").value;
        ui.source = el.querySelector("#ex-src").value;
        render();
      };
      el.querySelector("#ex-q").onchange = bindSearch;
      el.querySelector("#ex-src").onchange = bindSearch;
      el.querySelector("#ex-refresh").onclick = async () => {
        const r = await api("/business/experts?includeDisabled=true");
        experts = (r.data && r.data.items) || [];
        render();
      };

      el.querySelectorAll("[data-pick]").forEach((b) => {
        b.onclick = () => { ui.selected = b.dataset.pick; loadHistory(); renderKeepHistory(); };
      });
      function renderKeepHistory() {
        const prevInst = el.querySelector("#inv-inst") ? el.querySelector("#inv-inst").value : "";
        const prevCtx = el.querySelector("#inv-ctx") ? el.querySelector("#inv-ctx").value : "";
        const prevRes = el.querySelector("#inv-result") ? el.querySelector("#inv-result").innerHTML : "";
        render();
        el.querySelector("#inv-inst").value = prevInst;
        el.querySelector("#inv-ctx").value = prevCtx;
        el.querySelector("#inv-result").innerHTML = prevRes;
        loadHistory();
      }

      el.querySelectorAll("[data-toggle-inv]").forEach((b) => {
        b.onclick = async () => {
          try {
            await api("/business/agents/" + encodeURIComponent(b.dataset.toggleInv) + "/invoke-config", {
              method: "PUT", body: { invokeExpose: b.dataset.val === "1" },
            });
            toast("直调设置已更新");
            const r = await api("/business/experts?includeDisabled=true");
            experts = (r.data && r.data.items) || [];
            render();
          } catch (e) { toast("更新失败：" + e.message, "err"); }
        };
      });
      el.querySelectorAll("[data-goto-agents]").forEach((b) => {
        b.onclick = () => { location.hash = "#/agents"; };
      });
      el.querySelectorAll("[data-rsi]").forEach((b) => {
        b.onclick = () => { location.hash = "#/rsi?lineage=" + encodeURIComponent("expert:" + b.dataset.rsi); };
      });

      el.querySelector("#inv-agent").onchange = (ev) => {
        ui.selected = ev.target.value;
        renderKeepHistory();
      };

      async function loadHistory() {
        const hbox = el.querySelector("#inv-history");
        if (!hbox || !ui.selected) return;
        try {
          const r = await api("/business/experts/" + encodeURIComponent(ui.selected) + "/invocations?limit=12");
          const items = (r.data && r.data.items) || [];
          hbox.innerHTML = '<b>最近调用记录（' + items.length + "）</b>" +
            (items.length === 0 ? '<p class="sub">暂无调用记录</p>' : items.map((it) =>
              '<details style="margin-top:6px;border:1px solid var(--border,#3334);border-radius:6px;padding:6px 10px">' +
              '<summary style="cursor:pointer;font-size:12px">#' + it.invocationId + " · " + esc(it.status) + " · " + esc(String(it.createTime || "")) + " · " + (it.toolCalls || 0) + " 次工具</summary>" +
              '<div class="sub" style="margin:6px 0">调用方：' + esc(it.caller) + " · 任务 #" + it.taskId + " · 耗时 " + (it.durationMs || 0) + "ms</div>" +
              '<pre style="white-space:pre-wrap;font-size:12px;max-height:200px;overflow:auto">' + esc(it.resultSummary || it.instruction || "") + "</pre></details>"
            ).join(""));
        } catch (e) {
          hbox.innerHTML = '<div class="sub">历史加载失败：' + esc(e.message) + "</div>";
        }
      }

      el.querySelector("#inv-run").onclick = async () => {
        const agentKey = el.querySelector("#inv-agent").value;
        const taskId = Number(el.querySelector("#inv-task").value || 0);
        const instruction = el.querySelector("#inv-inst").value.trim();
        const context = el.querySelector("#inv-ctx").value.trim();
        ui.maxTurns = Number(el.querySelector("#inv-mt").value || 6);
        ui.timeoutSecs = Number(el.querySelector("#inv-ts").value || 180);
        const rbox = el.querySelector("#inv-result");
        if (!taskId) { toast("请选择执行任务"); return; }
        if (!instruction) { toast("请填写专家指令"); return; }
        rbox.innerHTML = '<div class="loading">专家运行中（真实 LLM 可能需要数十秒）…</div>';
        try {
          const r = await api("/business/experts/" + encodeURIComponent(agentKey) + "/invoke", {
            method: "POST",
            body: { taskId, instruction, context, maxTurns: ui.maxTurns, timeoutSecs: ui.timeoutSecs },
          });
          const d = r.data || {};
          rbox.innerHTML =
            '<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:8px">' +
            badge(d.status || "-", "st-completed") + badge("模式 " + (d.mode || "-"), "tier") +
            badge("回合 " + (d.turns || 0), "tier") + badge("工具 " + (d.toolCalls || 0) + " 次", "tier") +
            badge((d.durationMs || 0) + "ms", "muted") +
            "</div>" +
            '<pre style="white-space:pre-wrap;word-break:break-word;max-height:420px;overflow:auto;background:var(--bg-soft,#1116);padding:12px;border-radius:8px;font-size:13px;line-height:1.6">' +
            esc(d.answer || "（空回复）") + "</pre>" +
            '<div class="sub" style="margin-top:4px">invocationId #' + d.invocationId + " · Harness 版本 #" + (d.harnessVersionId || 0) + "</div>";
          loadHistory();
          const r2 = await api("/business/experts?includeDisabled=true");
          experts = (r2.data && r2.data.items) || experts;
        } catch (e) {
          rbox.innerHTML = '<div class="card error-card"><div class="card-body">调用失败：' + esc(e.message) + "</div></div>";
        }
      };

      loadHistory();
      // 切换选中专家时重绘左栏选中态
      el.querySelectorAll("[data-pick]").forEach((b) => {
        b.onclick = () => {
          ui.selected = b.dataset.pick;
          renderKeepHistory();
        };
      });
    }

    render();
    if (state.pageTimer) { clearInterval(state.pageTimer); state.pageTimer = null; }
  };
}
