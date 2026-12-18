// 智能体/Harness/BabelTele 视图 — 从 app.js 拆分出的独立 ES Module（共享依赖通过 ctx 注入）。
export function registerAgentsViews(ctx) {
  const { formatMessage, tf, shouldSubmitOnKey, $$, $, CHANNEL_LABEL, CHAT_SEND_MODE_OPTIONS, LOCALES, NAV, SEV_LABEL, STATUS_LABEL, api, apiMultipart, apiStream, applyTheme, badge, bindExchangeActions, chatSendModeHint, classifyArtifact, clearSession, closeModal, coverageGraphSvg, dataTable, downloadWithAuth, enterApp, esc, exchangeHtml, fmtSizeBytes, fmtTime, getChatSendMode, hasPerm, headersTable, loadCaptcha, lookup, mdLite, navigate, normalizeLang, openArtifactDataModal, openArtifactPreviewModal, openChangePasswordModal, openFindingDetail, openMfaModal, openModal, openProfileModal, openRevokeModal, openSearchModal, openTaskBatchCreate, openTaskQuickCreate, openTrafficExchangeModal, openWorkbench, parseHash, prettyBody, progressBar, registerAgentsViews, registerArtifactViewer, registerChatViews, registerFindingsViews, registerInfraViews, registerIntelViews, registerMonitorViews, registerSettingsViews, registerTrafficViews, renderShell, setChatSendMode, sevBadge, showLogin, state, statusBadge, subscribeChatSendMode, t, toast, tr, uiKey, views } = ctx;
views.agents = async (el) => {
  const ov = await api("/business/agents");
  const list = ov.data || [];
  if (!state.agentKey || !list.some((a) => a.agentKey === state.agentKey)) state.agentKey = list.length ? list[0].agentKey : "planner";
  const key = state.agentKey;
  const [vis, route, trigs, chain] = await Promise.all([
    api("/business/agents/" + encodeURIComponent(key) + "/visibility"),
    api("/business/agents/" + encodeURIComponent(key) + "/llm-route"),
    api("/business/agents/" + encodeURIComponent(key) + "/triggers"),
    api("/business/agents/" + encodeURIComponent(key) + "/prompt/chain"),
  ]);
  const a = list.find((x) => x.agentKey === key) || {};
  const v = vis.data || {};
  const rt = route.data || {};
  const triggerRows = trigs.data || [];
  const ch = chain.data || {};
  const toolSet = new Set(v.enabledTools || []);
  const skillSet = new Set(v.enabledSkills || []);
  const mcpSet = new Set(v.enabledMcp || []);
  const promptVarsText = JSON.stringify(a.promptVariables || {}, null, 2);
  el.innerHTML =
    '<div class="card"><div class="card-head"><b>智能体配置工作台</b><span class="hint">配置 / 提示词版本 / 预览 / 触发器 / 工具可见性 / LLM 路由覆盖</span><button class="btn btn-sm btn-primary" id="ag-new">＋ 新建 Agent</button></div><div class="card-body">' +
    '<div class="meta-row">' +
    list.map((x) => '<button class="btn btn-sm ' + (x.agentKey === key ? "btn-primary" : "") + '" data-agent="' + esc(x.agentKey) + '">' + esc(x.agentName || x.agentKey) + " " + badge(x.agentKey, "tier") + "</button>").join(" ") +
    "</div></div></div>" +
    '<div class="split"><div class="card"><div class="card-head"><b>运行配置 · ' + esc(key) + "</b>" + badge("提示词 v" + (a.promptVersion || 1), "tier") + '</div><div class="card-body form-stack">' +
    '<div class="form-row"><label>最大回合<input id="ag-turns" value="' + esc(a.maxTurns ?? 0) + '"/></label><label>单次运行秒数<input id="ag-secs" value="' + esc(a.runSeconds ?? 0) + '"/></label></div>' +
    '<div class="form-row"><label>模型<input id="ag-model" value="' + esc(a.model || "") + '"/></label><label>BabelTele 档位<input id="ag-tier" value="' + esc(a.babelTier || "") + '"/></label></div>' +
    '<div class="form-row"><label>LLM 通道 ID<input id="ag-pid" value="' + esc(a.llmProfileId ?? 0) + '"/></label><label>联网搜索<select id="ag-web"><option value="false"' + (a.webSearch ? "" : " selected") + '>关闭</option><option value="true"' + (a.webSearch ? " selected" : "") + '>开启</option></select></label><label>交互 Shell<select id="ag-shell"><option value="false"' + (a.interactiveShell ? "" : " selected") + '>关闭</option><option value="true"' + (a.interactiveShell ? " selected" : "") + '>开启</option></select></label></div>' +
    '<label>描述<input id="ag-desc" value="' + esc(a.description || "") + '"/></label>' +
    '<label>收尾指令 wrapup<textarea id="ag-wrapup" rows="2">' + esc(a.wrapup || "") + "</textarea></label>" +
    '<label>提示词变量（JSON）<textarea id="ag-vars" rows="3" class="mono">' + esc(promptVarsText) + "</textarea></label>" +
    '<div class="ops"><button class="btn btn-primary btn-sm" id="ag-save">保存配置</button></div></div></div>' +
    '<div class="card"><div class="card-head"><b>提示词</b><span class="hint">支持 {agent_key}/{date}/{user}/{task_name}/{task_goal}/{task_target} 与自定义变量</span></div><div class="card-body form-stack">' +
    '<textarea id="ag-prompt" rows="9">' + esc(a.prompt || "") + "</textarea>" +
    '<div class="form-row"><input id="ag-preview-goal" placeholder="预览用 taskGoal"/><input id="ag-preview-target" placeholder="预览用 taskTarget"/><button class="btn btn-sm" id="ag-preview">预览渲染</button></div>' +
    '<div class="ops"><button class="btn btn-primary btn-sm" id="ag-prompt-save">保存提示词（生成新版本）</button><button class="btn btn-sm" id="ag-prompt-reset">重置默认</button></div>' +
    '<div id="ag-preview-out"></div>' +
    '<div class="sub" style="margin-top:8px">版本历史（' + ((ch.versions || []).length) + "）</div>" +
    dataTable(["版本", "字节", "作者", "时间"], ch.versions || [], (x) => "<tr><td>v" + x.version + '</td><td class="mono">' + x.bytes + "</td><td>" + esc(x.createBy) + '</td><td class="mono">' + esc(x.createTime) + "</td></tr>", "暂无版本记录") +
    "</div></div></div>" +
    '<div class="card"><div class="card-head"><b>触发器（' + triggerRows.length + '）</b><span class="hint">on_start / on_complete / on_finding / manual / schedule；命中后写入任务 hint</span></div><div class="card-body">' +
    '<div class="form-grid" style="margin-bottom:8px"><input id="tr-name" placeholder="名称"/><select id="tr-kind"><option value="manual">manual</option><option value="on_start">on_start</option><option value="on_complete">on_complete</option><option value="on_finding">on_finding</option><option value="schedule">schedule</option></select><input id="tr-cond" placeholder="条件（关键词，逗号=AND，!排除）"/><input id="tr-action" placeholder="动作模板（{task_name} 等）"/><input id="tr-prio" value="0" placeholder="优先级" style="width:80px"/><button class="btn btn-primary" id="tr-add">新增触发器</button></div>' +
    dataTable(["ID", "名称", "类型", "条件", "动作模板", "优先级", "启用", "操作"], triggerRows, (t) => "<tr><td>" + t.triggerId + "</td><td><b>" + esc(t.name) + "</b></td><td>" + badge(t.kind, "tier") + '</td><td class="mono">' + esc(t.conditionExpr || "-") + '</td><td class="mono">' + esc((t.actionTemplate || "").slice(0, 60)) + "</td><td>" + t.priority + "</td><td>" + (t.enabled ? badge("启用", "st-completed") : badge("停用", "tier")) +
      '</td><td class="ops"><button class="btn btn-sm" data-tredit="' + t.triggerId + '">编辑</button><button class="btn btn-sm" data-trtoggle="' + t.triggerId + '" data-en="' + (t.enabled ? "1" : "0") + '">' + (t.enabled ? "停用" : "启用") + '</button><button class="btn btn-sm btn-danger" data-trdel="' + t.triggerId + '">删除</button></td></tr>', "暂无触发器") +
    '<div class="form-row" style="margin-top:8px"><input id="tr-task" value="1" placeholder="任务 ID"/><button class="btn btn-sm" id="tr-run">对任务手动触发</button></div>' +
    "</div></div>" +
    '<div class="split"><div class="card"><div class="card-head"><b>工具 / 技能 / MCP 可见性</b><span class="hint">不勾选=不注入该 Agent</span></div><div class="card-body">' +
    '<div class="sub">领域工具</div><div class="check-grid">' + (v.availableTools || []).map((n) => '<label class="chk"><input type="checkbox" data-vis-tool="' + esc(n) + '"' + (toolSet.has(n) ? " checked" : "") + "/>" + esc(n) + "</label>").join("") + "</div>" +
    '<div class="sub" style="margin-top:8px">技能</div><div class="check-grid">' + (v.availableSkills || []).map((s) => '<label class="chk"><input type="checkbox" data-vis-skill="' + esc(s.name) + '"' + (skillSet.has(s.name) ? " checked" : "") + "/>" + esc(s.name) + "</label>").join("") + "</div>" +
    '<div class="sub" style="margin-top:8px">MCP 服务</div><div class="check-grid">' + ((v.availableMcp || []).length ? v.availableMcp.map((m) => '<label class="chk"><input type="checkbox" data-vis-mcp="' + esc(m.name) + '"' + (mcpSet.has(m.name) ? " checked" : "") + "/>" + esc(m.name) + "</label>").join("") : '<span class="sub">暂无 MCP 服务</span>') + "</div>" +
    '<div class="ops" style="margin-top:8px"><button class="btn btn-primary btn-sm" id="vis-save">保存可见性</button><button class="btn btn-sm" id="vis-none">清空（全部可见）</button></div></div></div>' +
    '<div class="card"><div class="card-head"><b>LLM 路由与覆盖</b></div><div class="card-body">' +
    '<div class="meta-row">' + badge("Agent 通道 ID " + (rt.llmProfileId ?? 0), "tier") + badge("解析通道 " + ((rt.profile && (rt.profile.profileName + " / " + rt.profile.model)) || "按任务/角色路由"), "tier") + "</div>" +
    '<p class="hint">' + esc(rt.note || "") + "</p>" +
    '<div class="form-grid" style="margin:8px 0"><input id="ov-pid" placeholder="通道 profileId"/><input id="ov-effort" placeholder="effort（如 high/low）"/><input id="ov-prompt" placeholder="通道级提示词覆盖（可空）"/><button class="btn btn-primary btn-sm" id="ov-save">保存覆盖</button></div>' +
    dataTable(["通道", "effort", "覆盖提示词", "更新时间", "操作"], rt.overrides || [], (o) => "<tr><td>#" + o.profileId + "</td><td>" + esc(o.effort || "") + '</td><td class="mono">' + esc((o.prompt || "").slice(0, 80)) + '</td><td class="mono">' + esc(o.updatedAt || "") + '</td><td class="ops"><button class="btn btn-sm btn-danger" data-ovdel="' + o.profileId + '">删除</button></td></tr>', "暂无覆盖") +
    "</div></div></div>";

  const agNewBtn = $("#ag-new");
  if (agNewBtn) {
    agNewBtn.onclick = () => {
      openModal(
        "新建 Agent",
        '<div class="form-stack">' +
          '<div class="form-row"><label>Agent Key（英文唯一标识）<input id="agn-key" placeholder="如 custom-recon"/></label><label>显示名称<input id="agn-name" placeholder="如 自定义侦察"/></label></div>' +
          '<div class="form-row"><label>角色<select id="agn-role"><option value="worker">worker</option><option value="planner">planner</option><option value="reporter">reporter</option><option value="mainagent">mainagent</option><option value="pentest">pentest</option><option value="auto">auto</option></select></label><label>模型<input id="agn-model" value="mock-ruoyi-agent"/></label><label>BabelTele 档位<input id="agn-tier" value="BT-L2"/></label></div>' +
          '<label>描述<input id="agn-desc" placeholder="这个 Agent 负责什么"/></label>' +
          '<label>系统提示词<textarea id="agn-prompt" rows="6">你是 ruoyi 若依平台的自定义 Agent，按任务目标与授权范围执行。</textarea></label>' +
          '<div class="ops"><button class="btn btn-primary" id="agn-save">创建</button></div></div>',
        true,
      );
      $("#agn-save").onclick = async () => {
        try {
          const key = $("#agn-key").value.trim();
          if (!key) return toast("Agent Key 不能为空", "err");
          const body = {
            agentKey: key,
            agentName: $("#agn-name").value.trim() || key,
            role: $("#agn-role").value,
            model: $("#agn-model").value.trim() || "mock-ruoyi-agent",
            babelTier: $("#agn-tier").value.trim() || "BT-L2",
            description: $("#agn-desc").value.trim(),
            prompt: $("#agn-prompt").value,
            tools: [],
            enabled: true,
          };
          const r = await api("/business/agent", { method: "POST", body });
          toast(r.msg || "创建成功");
          state.agentKey = key;
          closeModal();
          navigate("agents");
        } catch (e) {
          toast(e.message, "err");
        }
      };
    };
  }

  const parseVars = () => {
    try {
      const x = JSON.parse($("#ag-vars").value.trim() || "{}");
      return x && typeof x === "object" ? x : {};
    } catch {
      return {};
    }
  };
  $("#ag-save").onclick = async () => {
    try {
      const r = await api("/business/agents/" + encodeURIComponent(key) + "/config", { method: "PUT", body: {
        maxTurns: Number($("#ag-turns").value) || 0,
        runSeconds: Number($("#ag-secs").value) || 0,
        webSearch: $("#ag-web").value === "true",
        interactiveShell: $("#ag-shell").value === "true",
        llmProfileId: Number($("#ag-pid").value) || 0,
        model: $("#ag-model").value.trim(),
        babelTier: $("#ag-tier").value.trim(),
        description: $("#ag-desc").value.trim(),
        wrapup: $("#ag-wrapup").value,
        promptVariables: parseVars(),
        enabledTools: Array.from(el.querySelectorAll("[data-vis-tool]:checked")).map((x) => x.dataset.visTool),
        enabledSkills: Array.from(el.querySelectorAll("[data-vis-skill]:checked")).map((x) => x.dataset.visSkill),
        enabledMcp: Array.from(el.querySelectorAll("[data-vis-mcp]:checked")).map((x) => x.dataset.visMcp),
      } });
      toast(r.msg || "配置已保存");
      navigate("agents");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#ag-prompt-save").onclick = async () => {
    try {
      const r = await api("/business/agents/" + encodeURIComponent(key) + "/prompt", { method: "PUT", body: { prompt: $("#ag-prompt").value, variables: parseVars() } });
      toast(r.msg || "提示词已保存");
      navigate("agents");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#ag-prompt-reset").onclick = async () => {
    if (!confirm("重置为默认提示词？（会生成新版本）")) return;
    try {
      const r = await api("/business/agents/" + encodeURIComponent(key) + "/prompt/reset", { method: "POST" });
      toast(r.msg || "已重置");
      navigate("agents");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#ag-preview").onclick = async () => {
    try {
      const r = await api("/business/agents/" + encodeURIComponent(key) + "/prompt/preview", { method: "POST", body: {
        prompt: $("#ag-prompt").value,
        taskGoal: $("#ag-preview-goal").value.trim(),
        taskTarget: $("#ag-preview-target").value.trim(),
        variables: parseVars(),
      } });
      const d = r.data || {};
      $("#ag-preview-out").innerHTML =
        '<div class="meta-row">' + badge("渲染后 " + (d.bytes ?? 0) + " 字节", "tier") + ((d.unresolvedVariables || []).length ? badge("未解析变量 " + d.unresolvedVariables.join(","), "st-failed") : badge("变量全部解析", "st-completed")) + "</div>" +
        '<pre class="code">' + esc(d.rendered || "") + "</pre>";
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#tr-add").onclick = async () => {
    try {
      const r = await api("/business/agents/" + encodeURIComponent(key) + "/triggers", { method: "POST", body: {
        name: $("#tr-name").value.trim(), kind: $("#tr-kind").value, conditionExpr: $("#tr-cond").value.trim(),
        actionTemplate: $("#tr-action").value.trim(), priority: Number($("#tr-prio").value) || 0,
      } });
      toast(r.msg || "触发器已新增");
      navigate("agents");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#tr-run").onclick = async () => {
    try {
      const r = await api("/business/agents/" + encodeURIComponent(key) + "/triggers/run/" + (Number($("#tr-task").value) || 1), { method: "POST" });
      toast(r.msg || "已触发");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#vis-save").onclick = async () => {
    try {
      const r = await api("/business/agents/" + encodeURIComponent(key) + "/visibility", { method: "PUT", body: {
        tools: Array.from(el.querySelectorAll("[data-vis-tool]:checked")).map((x) => x.dataset.visTool),
        skills: Array.from(el.querySelectorAll("[data-vis-skill]:checked")).map((x) => x.dataset.visSkill),
        mcp: Array.from(el.querySelectorAll("[data-vis-mcp]:checked")).map((x) => x.dataset.visMcp),
      } });
      toast(r.msg || "可见性已保存");
      navigate("agents");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#vis-none").onclick = async () => {
    try {
      const r = await api("/business/agents/" + encodeURIComponent(key) + "/visibility", { method: "PUT", body: { tools: [], skills: [], mcp: [] } });
      toast(r.msg || "已清空可见性限制");
      navigate("agents");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#ov-save").onclick = async () => {
    try {
      const r = await api("/business/agents/" + encodeURIComponent(key) + "/llm-overrides", { method: "POST", body: {
        profileId: Number($("#ov-pid").value) || 0, effort: $("#ov-effort").value.trim(), prompt: $("#ov-prompt").value.trim(),
      } });
      toast(r.msg || "覆盖已保存");
      navigate("agents");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  el.onclick = async (ev) => {
    const btn = ev.target.closest("button");
    if (!btn) return;
    const d = btn.dataset;
    try {
      if (d.agent) {
        state.agentKey = d.agent;
        return navigate("agents");
      }
      if (d.tredit) {
        const t = triggerRows.find((x) => String(x.triggerId) === d.tredit);
        if (!t) return;
        const name = prompt("触发器名称", t.name || "");
        if (name === null) return;
        const cond = prompt("条件/调度表达式（关键词逗号=AND，!排除；schedule 用 every:60 等）", t.conditionExpr || "");
        if (cond === null) return;
        const action = prompt("动作模板", t.actionTemplate || "");
        if (action === null) return;
        const prio = prompt("优先级", String(t.priority ?? 0));
        if (prio === null) return;
        const r = await api("/business/triggers/" + d.tredit, { method: "PUT", body: { name: name.trim(), conditionExpr: cond.trim(), actionTemplate: action.trim(), priority: Number(prio) || 0 } });
        toast(r.msg || "已更新");
        return navigate("agents");
      }
      if (d.trtoggle) {
        const r = await api("/business/triggers/" + d.trtoggle, { method: "PUT", body: { enabled: d.en !== "1" } });
        toast(r.msg || "已更新");
        return navigate("agents");
      }
      if (d.trdel) {
        if (!confirm("删除该触发器？")) return;
        await api("/business/triggers/" + d.trdel, { method: "DELETE" });
        toast("已删除");
        return navigate("agents");
      }
      if (d.ovdel) {
        await api("/business/agents/" + encodeURIComponent(key) + "/llm-overrides/" + d.ovdel, { method: "DELETE" });
        toast("已删除覆盖");
        return navigate("agents");
      }
    } catch (e) {
      toast(e.message, "err");
    }
  };
};

views.harness = async (el) => {
  const [g, st, runs] = await Promise.all([api("/business/harness/graph"), api("/business/harness/stats"), api("/business/harness/runs?limit=10")]);
  const d = g.data;
  const graph = d.graph || {};
  const summary = d.summary || {};
  const nodes = graph.nodes || [];
  const h = (st.data && st.data.harness) || {};
  const rows = runs.rows || [];
  el.innerHTML =
    '<div class="stat-grid">' +
    '<div class="stat"><div class="stat-label">EDG 节点 / 边</div><div class="stat-num">' + (summary.nodeCount ?? 0) + " <small>/ " + (summary.edgeCount ?? 0) + '</small></div><div class="stat-sub">可绕过节点：' + esc((summary.bypassableNodes || []).join("、")) + "</div></div>" +
    '<div class="stat"><div class="stat-label">慢路径估算 Token</div><div class="stat-num">' + (summary.slow_path_estimated_tokens ?? summary.slowPathEstimatedTokens ?? 0) + '</div><div class="stat-sub">模型调用 + 报告撰写</div></div>' +
    '<div class="stat"><div class="stat-label">累计 GDR/CCS 替换</div><div class="stat-num">' + (h.fastSubs ?? 0) + '</div><div class="stat-sub">慢调用 ' + (h.slowCalls ?? 0) + " 次</div></div>" +
    '<div class="stat"><div class="stat-label">累计节省 Token</div><div class="stat-num">' + (h.savedTokens ?? 0) + '</div><div class="stat-sub">节省率 ' + (((h.savingRatio ?? 0) * 100).toFixed(1)) + "%</div></div>" +
    "</div>" +
    '<div class="card"><div class="card-head"><b>EDG 执行决策图（ruoyi-pentest-harness）</b><button class="btn btn-sm btn-primary" id="h-demo">运行离线演示（Mock + Mock bash）</button></div><div class="card-body">' +
    dataTable(["节点 ID", "标签", "类型", "操作", "可绕过", "估算 Token"], nodes, (n) =>
      '<tr><td class="mono">' + esc(n.id) + "</td><td><b>" + esc(n.label) + "</b></td><td>" + badge(n.kind, "tier") + "</td><td>" + esc(n.operation) + "</td><td>" + (n.bypassable ? "是" : "") + "</td><td>" + (n.expected_local_cost_tokens || 0) + "</td></tr>",
    ) +
    "</div></div>" +
    '<div class="split"><div class="card"><div class="card-head"><b>FreeHand 极简运行时说明（' + ((d.freehand?.runtimePrompt || "").split(/\s+/).length) + ' 词）</b></div><div class="card-body"><div class="meta-row">' + badge("工具 " + (d.freehand?.toolNames || []).join(","), "tier") + "</div>" +
    '<pre class="code">' + esc(d.freehand?.runtimePrompt || "") + "</pre></div></div>" +
    '<div class="card"><div class="card-head"><b>GDR / CCS / BabelTele 策略</b></div><div class="card-body"><pre class="code">' + esc(JSON.stringify({ gdr: d.harnessmm?.gdr, ccs: d.harnessmm?.ccs, babeltele: d.babeltele }, null, 2)) + "</pre></div></div></div>" +
    '<div class="card"><div class="card-head"><b>运行记录</b></div><div class="card-body">' +
    dataTable(["Run", "任务", "状态", "回合", "慢调用", "替换次数", "节省 Token", "节省率", "模型", "时间", "操作"], rows, (r) =>
      "<tr><td>" + r.runId + "</td><td>" + r.taskId + "</td><td>" + statusBadge(r.status) + "</td><td>" + r.turns + "</td><td>" + r.slowModelCalls + "</td><td>" + r.fastSubstitutions + "</td><td>" + r.savedTokens + "</td><td>" + ((r.savingRatio || 0) * 100).toFixed(1) + '%</td><td class="mono">' + esc(r.model) + '</td><td class="mono">' + esc(r.createTime) + '</td><td class="ops"><button class="btn btn-sm" data-run="' + r.runId + '">证书/账本</button></td></tr>',
    ) +
    "</div></div>";
  $("#h-demo").onclick = async () => {
    try {
      toast("Harness 离线演示运行中…");
      const r = await api("/business/harness/demo", { method: "POST", body: { taskId: 1, tier: "BT-L2" } });
      const x = r.data;
      openModal(
        "Harness 演示结果（run #" + x.runId + "）",
        '<div class="meta-row">' + statusBadge(x.status) + badge("回合 " + x.turns, "tier") + "</div>" +
          '<pre class="code">' + esc(JSON.stringify({ ledger: x.ledger, bankAdmission: x.bankAdmission, certificates: (x.certificates || []).map((c) => ({ candidate: c.candidate_id, bypassed: c.bypassed_slow_callback_id, schema: c.schema, valid: c.valid_substitution })), finalText: x.finalText }, null, 2)) + "</pre>",
        true,
      );
      navigate("harness");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  el.onclick = async (ev) => {
    const btn = ev.target.closest("button");
    if (!btn || !btn.dataset.run) return;
    try {
      const r = await api("/business/harness/run/" + btn.dataset.run);
      const rep = r.data.reportJson || {};
      openModal(
        "Harness Run #" + btn.dataset.run + " · 证书与账本",
        '<pre class="code">' + esc(JSON.stringify({ ledger: rep.ledger, bank_admission: rep.bank_admission, certificates: (rep.certificates || []).map((c) => ({ candidate: c.candidate_id, bypassed: c.bypassed_slow_callback_id, call: c.call_id, schema: c.schema, native_action_hash: c.native_action_hash, valid: c.valid_substitution })), final_text: rep.final_text }, null, 2)) + "</pre>",
        true,
      );
    } catch (e) {
      toast(e.message, "err");
    }
  };
};

views.babel = async (el) => {
  const [st, msgs] = await Promise.all([api("/business/babel/stats"), api("/business/babel/messages?limit=30")]);
  const s = st.data || {};
  const bus = s.bus || {};
  const rows = msgs.rows || [];
  el.innerHTML =
    '<div class="stat-grid">' +
    '<div class="stat"><div class="stat-label">协议</div><div class="stat-num" style="font-size:20px">' + esc(s.contentEncoding || "babeltele/1.0") + '</div><div class="stat-sub">默认档位 ' + esc(s.defaultTier || "BT-L2") + "</div></div>" +
    '<div class="stat"><div class="stat-label">已发送消息</div><div class="stat-num">' + (bus.sent ?? 0) + '</div><div class="stat-sub">拒收 ' + (bus.rejected ?? 0) + " 条</div></div>" +
    '<div class="stat"><div class="stat-label">Agent 通道压缩节省率</div><div class="stat-num">' + (((bus.tokenSavingRatio ?? 0) * 100).toFixed(1)) + '%</div><div class="stat-sub">' + (bus.agentSourceTokens ?? 0) + " → " + (bus.agentEncodedTokens ?? 0) + " tokens</div></div>" +
    '<div class="stat"><div class="stat-label">持久化消息</div><div class="stat-num">' + (s.persisted?.total ?? 0) + '</div><div class="stat-sub">Agent ' + (s.persisted?.agentMessages ?? 0) + " · 报告 " + (s.persisted?.reportMessages ?? 0) + " · 详情 " + (s.persisted?.findingMessages ?? 0) + "</div></div>" +
    "</div>" +
    '<div class="split"><div class="card"><div class="card-head"><b>编译（自然语言 → BabelTele）</b></div><div class="card-body form-col">' +
    '<textarea id="b-text" rows="4">请对 http://10.0.0.1:8080/api/users?userId=7 进行未授权访问测试，目标是读取其他用户的密码，并且不要修改任何业务数据。</textarea>' +
    '<div class="toolbar"><select id="b-tier"><option>BT-L0</option><option>BT-L1</option><option selected>BT-L2</option><option>BT-L3</option></select><button class="btn btn-primary" id="b-compile">编译并审计</button><button class="btn" id="b-decode">回译</button></div>' +
    '<div id="b-result"></div></div></div>' +
    '<div class="card"><div class="card-head"><b>封缄消息（按通道强制策略）</b></div><div class="card-body form-col">' +
    '<div class="form-grid"><input id="s-from" value="planner" placeholder="from" /><input id="s-to" value="worker" placeholder="to" /></div>' +
    '<select id="s-channel"><option value="agent">agent — 强制 BabelTele 压缩（纯自然语言散文拒收）</option><option value="report">report — 报告撰写（中文自然语言豁免）</option><option value="finding_detail">finding_detail — 漏洞详情（中文自然语言豁免）</option></select>' +
    '<textarea id="s-content" rows="4">请对 http://127.0.0.1:8080/api/orders?orderId=1001 进行越权读取测试，目标是读取其他用户的订单数据，并且不要修改订单。</textarea>' +
    '<div class="toolbar"><button class="btn btn-primary" id="s-seal">封缄并审计</button></div><div id="s-result"></div></div></div></div>' +
    '<div class="card"><div class="card-head"><b>最近消息（持久化于 PostgreSQL）</b></div><div class="card-body">' +
    dataTable(["ID", "任务", "发送方 → 接收方", "通道", "档位", "内容（解码/原文）", "时间"], rows, (m) =>
      "<tr><td>" + m.messageId + "</td><td>" + m.taskId + '</td><td class="mono">' + esc(m.sender) + " → " + esc(m.receiver) + "</td><td>" + esc(CHANNEL_LABEL[m.channel] || m.channel) + "</td><td>" + badge(m.tier, "tier") + '</td><td class="mono" style="max-width:420px;white-space:pre-wrap">' + esc(String(m.content || "").slice(0, 180)) + '</td><td class="mono">' + esc(m.createTime) + "</td></tr>",
    ) +
    "</div></div>";
  $("#b-compile").onclick = async () => {
    try {
      const r = await api("/business/babel/compile", { method: "POST", body: { text: $("#b-text").value, tier: $("#b-tier").value } });
      const x = r.data;
      const f = x.fidelity || {};
      const a = x.audit || {};
      $("#b-result").innerHTML =
        '<div class="meta-row">' + badge("档位 " + x.tier, "tier") + badge("编码 " + x.contentEncoding, "tier") + badge("保真 " + (f.passed ? "通过" : "失败"), f.passed ? "st-completed" : "st-failed") + badge("审计 " + (a.passed ? "通过" : "失败"), a.passed ? "st-completed" : "st-failed") + "</div>" +
        '<pre class="code">' + esc(x.text) + "</pre>" +
        '<pre class="code" style="margin-top:8px">' + esc(JSON.stringify({ entityRetention: f.entityRetention, compression: f.compression, tokensSrc: f.tokensSrc, tokensDst: f.tokensDst, anchors: x.anchors, audit: { tier1: a.tier1Anchor?.passed, tier2: a.tier2Structural?.passed, tier3: a.tier3Guardrail?.passed } }, null, 2)) + "</pre>";
    } catch (e) {
      $("#b-result").innerHTML = '<div class="card error-card"><div class="card-body">' + esc(e.message) + "</div></div>";
    }
  };
  $("#b-decode").onclick = async () => {
    try {
      const r = await api("/business/babel/decode", { method: "POST", body: { text: $("#b-text").value } });
      $("#b-result").innerHTML = '<pre class="code">' + esc(r.data.text) + "</pre>";
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#s-seal").onclick = async () => {
    try {
      const r = await api("/business/babel/seal", { method: "POST", body: { from: $("#s-from").value, to: $("#s-to").value, channel: $("#s-channel").value, content: $("#s-content").value } });
      const x = r.data;
      $("#s-result").innerHTML =
        '<div class="meta-row">' + badge("通道 " + x.channel, "tier") + badge("档位 " + x.tier, "tier") + badge(x.naturalLanguage ? "中文自然语言豁免" : "BabelTele 压缩", "tier") + badge("审计 " + (x.audit?.passed ? "通过" : "失败"), x.audit?.passed ? "st-completed" : "st-failed") + "</div>" +
        '<pre class="code">' + esc(JSON.stringify({ decoded: x.decoded, metadata: x.envelope?.params?.message?.metadata, audit: { tier1: x.audit?.tier1Anchor?.passed, tier2: x.audit?.tier2Structural?.passed, tier3: x.audit?.tier3Guardrail?.passed } }, null, 2)) + "</pre>";
    } catch (e) {
      $("#s-result").innerHTML = '<div class="card error-card"><div class="card-body">' + esc(e.message) + "</div></div>";
    }
  };
};
}
