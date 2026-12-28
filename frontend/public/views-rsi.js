// Agent RSI Harness 自进化工作台 — 独立 ES Module。
// 融合 RRSI（退火预算/历史 L_t/剪枝 B_t/噪声地板/成本规则/非补偿 guards）、Harness²（Propose–Probe–Compose 与经验库）、
// ModularRSI（树级门禁与 rebase 重跑规则/冻结后评估）、Meta-Harness（环境预引导 genome 参数）。

export function registerRsiViews(ctx) {
  const { views, api, esc, badge, toast, state } = ctx;

  const SCENARIOS = [
    { v: "bootstrap_heavy", t: "bootstrap_heavy（环境冷启动探测）" },
    { v: "premature_stop", t: "premature_stop（弱证据草率收工）" },
    { v: "long_output", t: "long_output（大输出证据保留）" },
    { v: "blocked_bypass", t: "blocked_bypass（防护拦截绕过检索）" },
    { v: "expert_delegation", t: "expert_delegation（跨领域专家委派）" },
    { v: "generic", t: "generic（通用场景）" },
  ];

  views.rsi = async (el, params = {}) => {
    const ui = {
      lineageId: params.lineage || "default",
      runKey: "",
      detail: null,
      lineages: [],
      runResult: null,
      selectedVersion: null,
      refineResult: null,
      previewResult: null,
    };

    const getJson = (p) => api(p);
    const postJson = (p, body) => api(p, { method: "POST", body: body || {} });

    async function loadAll() {
      const [linR, detR, casesR, runsR] = await Promise.all([
        getJson("/business/rsi/lineages"),
        getJson("/business/rsi/lineages/" + encodeURIComponent(ui.lineageId)).catch(() => null),
        getJson("/business/rsi/cases").catch(() => ({ data: { cases: [] } })),
        getJson("/business/rsi/runs").catch(() => ({ data: { runs: [] } })),
      ]);
      ui.lineages = (linR.data && linR.data.lineages) || [];
      if (!ui.lineages.some((l) => l.lineageId === ui.lineageId) && ui.lineages.length) ui.lineageId = ui.lineages[0].lineageId;
      ui.detail = detR ? detR.data : null;
      ui.cases = (casesR.data && casesR.data.cases) || [];
      ui.runs = (runsR.data && runsR.data.runs) || [];
      if (!ui.runKey && ui.runs.length) {
        const match = ui.runs.find((r) => r.lineageId === ui.lineageId) || ui.runs[0];
        ui.runKey = match.runKey;
      }
    }

    function lineageOptions() {
      const opts = ui.lineages.map((l) => '<option value="' + esc(l.lineageId) + '"' + (ui.lineageId === l.lineageId ? " selected" : "") + ">" + esc(l.lineageId) + (l.lineageId.startsWith("expert:") ? "（专家专属谱系）" : "") + "</option>");
      if (!ui.lineages.some((l) => l.lineageId === ui.lineageId)) {
        opts.push('<option value="' + esc(ui.lineageId) + '" selected>' + esc(ui.lineageId) + "</option>");
      }
      return opts.join("");
    }

    function render() {
      const d = ui.detail || {};
      const linInfo = d.lineage || {};
      const hs = d.historySummary || {};
      const activeV = (d.versions || []).find((v) => v.versionId === linInfo.active_version_id);
      let activeEval = {};
      try { activeEval = typeof activeV.evalJson === "string" ? JSON.parse(activeV.evalJson || "{}") : (activeV.evalJson || {}); } catch { activeEval = {}; }

      const versionsHtml = (d.versions || []).slice(0, 20).map((v) => {
        let ev = {};
        try { ev = typeof v.evalJson === "string" ? JSON.parse(v.evalJson || "{}") : (v.evalJson || {}); } catch { ev = {}; }
        const stBadge = v.status === "active" ? badge("active", "st-completed") : v.status === "rejected" ? badge("rejected", "st-failed") : badge(v.status, "tier");
        return '<tr><td>#' + v.versionId + '</td><td>' + esc(v.label || "") + '</td><td>' + stBadge + '</td><td>gen ' + (v.generation || 0) + '</td>' +
          '<td>' + (ev.S !== undefined && ev.S !== null ? Number(ev.S).toFixed(4) : "-") + "</td>" +
          '<td>' + (ev.C ? Math.round(ev.C) : "-") + '</td><td class="sub">' + esc(v.origin || "") + '</td>' +
          '<td><button class="btn btn-sm" data-vdet="' + v.versionId + '">详情</button> ' +
          (v.status !== "active" && v.status !== "rejected" ? '<button class="btn btn-sm btn-primary" data-vprom="' + v.versionId + '">晋升</button>' : "") + "</td></tr>";
      }).join("");

      const histHtml = (d.history || []).slice(0, 20).map((h) =>
        '<tr><td>' + h.round + '</td><td><code>' + esc(h.component) + '</code></td><td>' + esc(String(h.hypothesis || "").slice(0, 44)) + '</td>' +
        '<td>' + (h.deltaS !== null && h.deltaS !== undefined ? Number(h.deltaS).toFixed(4) : "-") + '</td>' +
        '<td>' + esc(h.outcome || "") + (h.accepted ? " ✓" : "") + "</td></tr>"
      ).join("");

      const compTags = (arr, color) => (arr || []).map((c) => '<span class="badge" style="margin:2px">' + esc(c) + "</span>").join("") || '<span class="sub">无</span>';

      const sv = ui.selectedVersion;
      const svHtml = sv
        ? '<div style="margin-top:12px;border-top:1px solid var(--border,#3334);padding-top:10px">' +
          '<b>版本 #' + sv.versionId + ' 详情：' + esc(sv.label || "") + '</b>' +
          '<div class="sub" style="margin:4px 0">状态 ' + esc(sv.status) + ' · 父版本 #' + (sv.parentId || 0) + ' · 创建人 ' + esc(sv.createBy || "") + "</div>" +
          '<div class="sub">Critic：' + esc(JSON.stringify(sv.critic || {}).slice(0, 260)) + "</div>" +
          '<div class="sub">门禁：' + esc(JSON.stringify(sv.gates || {})) + "</div>" +
          (Array.isArray(sv.diffVsParent) && sv.diffVsParent.length
            ? '<b style="display:block;margin-top:8px">字段 Diff（相对父版本）：</b>' + sv.diffVsParent.map((e) =>
                '<div style="font-size:12px;padding:3px 0;border-bottom:1px dashed #3333"><code>' + esc(e.field) + '</code> <span style="opacity:.6">(' + esc(e.component) + ')</span>：' +
                '<span style="color:#c66">' + esc(JSON.stringify(e.before)) + '</span> → <span style="color:#6c6">' + esc(JSON.stringify(e.after)) + "</span></div>"
              ).join("")
            : '<p class="sub">与父版本无字段差异</p>') +
          '<details style="margin-top:8px"><summary class="sub">完整 Genome JSON</summary><pre style="font-size:11px;max-height:220px;overflow:auto">' + esc(JSON.stringify(sv.genomeObj || {}, null, 2)) + "</pre></details>" +
          "</div>"
        : "";

      const runsHtml = (ui.runs || []).filter((r) => r.lineageId === ui.lineageId).map((r) =>
        '<option value="' + esc(r.runKey) + '"' + (ui.runKey === r.runKey ? " selected" : "") + ">" + esc(r.runKey) + "（" + (r.currentRound || 0) + "/" + (r.totalRounds || 0) + " · " + esc(r.status || "") + "）</option>"
      ).join("");

      el.innerHTML =
        '<div class="pg-head"><h1 class="pg-title">Agent RSI Harness 自进化</h1>' +
        '<p class="pg-sub">融合 RRSI（退火编辑预算、历史 L_t 与剪枝集 B_t、停滞探索、Critic 泄漏/安全审查、噪声地板+成本规则+非补偿 guards）、Harness²（任务级 Propose–Probe–Compose 与持久经验库）、ModularRSI（模块门禁、树级 rebase 重跑与评估冻结）与 Meta-Harness（环境预引导 genome）。</p></div>' +
        '<div class="card" style="margin-bottom:14px;border-left:3px solid #4f8cff"><div class="card-body sub" style="line-height:1.7">' +
        '<b>安全边界（不可被进化修改）</b>：演进只改变声明式 Harness 参数（提示补丁、上下文注入、工具偏好、收工门禁、轮次预算、专家委派策略）；Rust 源码不被自修改。所有工具执行仍经过 Contract-1 工具白名单、command_scope_guard Scope 硬闸、拦截审批与 RBAC；enableBash 受角色权限硬约束；收工门禁与无增量兜底禁止同时关闭。默认需人工批准晋升，晋升前强制 Held-out 泛化非退化校验，支持事务 CAS 与一键回滚。</div></div>' +
        '<div class="card" style="margin-bottom:14px"><div class="card-body" style="display:flex;flex-wrap:wrap;gap:10px;align-items:center">' +
        '<b>谱系</b><select id="rsi-lid">' + lineageOptions() + '</select>' +
        '<button class="btn btn-sm" id="rsi-new-lin">+ 新建专家谱系进化（输入 expert:agent_key）</button>' +
        '<button class="btn btn-sm" id="rsi-reload">刷新</button>' +
        '<span class="sub">当前 Active：#' + (linInfo.active_version_id || 0) + (activeV ? " " + esc(activeV.label || "") : "") + " · S* = " + (linInfo.s_best !== undefined ? Number(linInfo.s_best).toFixed(4) : "-") + "</span>" +
        '<label style="margin-left:auto;font-size:12px"><input type="checkbox" id="rsi-autopromo"' + (linInfo.auto_promote ? " checked" : "") + '/> 自动晋升（关闭则需人工审批）</label>' +
        "</div></div>" +
        '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:14px;align-items:start">' +

        // Card 1: Run
        '<div class="card"><div class="card-head"><b>1. 进化搜索 Run（RRSI Algorithm 1+2）</b></div><div class="card-body">' +
        '<div style="display:grid;grid-template-columns:repeat(3,1fr);gap:8px">' +
        '<label class="field"><span>总轮数 T</span><input type="number" id="rp-T" value="5" min="1" max="50"/></label>' +
        '<label class="field"><span>候选数 k</span><input type="number" id="rp-k" value="3" min="1" max="12"/></label>' +
        '<label class="field"><span>噪声带 delta</span><input type="number" step="0.005" id="rp-delta" value="0.01"/></label>' +
        '<label class="field"><span>退火 b_min</span><input type="number" id="rp-bmin" value="1" min="1"/></label>' +
        '<label class="field"><span>退火 b_max</span><input type="number" id="rp-bmax" value="3" min="1"/></label>' +
        '<label class="field"><span>模式</span><select id="rp-mode"><option value="sim">sim（确定性回放）</option><option value="live">live（真实 LLM）</option></select></label>' +
        "</div>" +
        '<div style="display:flex;gap:14px;flex-wrap:wrap;margin:8px 0;font-size:12px">' +
        '<label><input type="checkbox" id="rp-promote"/> 自动晋升胜者（仍需过安全/heldout 门禁）</label>' +
        '<label><input type="checkbox" id="rp-llmp"/> LLM Proposer lane</label>' +
        '<label><input type="checkbox" id="rp-llmc"/> LLM Critic lane</label>' +
        "</div>" +
        '<div class="field" id="rp-live-wrap" style="display:none"><span>live 执行上下文 liveTaskId（已授权任务编号）</span><input type="number" id="rp-live-id" placeholder="输入已批准任务 task_id"/></div>' +
        '<div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px">' +
        '<button class="btn btn-primary btn-sm" id="rp-create">创建 Run</button>' +
        '<button class="btn btn-sm" id="rp-step">单步 1 轮</button>' +
        '<button class="btn btn-sm" id="rp-run">后台连跑</button>' +
        '<button class="btn btn-sm btn-danger" id="rp-stop">停止</button>' +
        "</div>" +
        '<div class="field" style="margin-top:10px"><span>选择已有 Run</span><select id="rp-existing">' + (runsHtml || '<option value="">（该谱系暂无 run，请先创建）</option>') + "</select></div>" +
        '<div id="rp-result" style="margin-top:10px">' +
        (ui.runResult
          ? '<div class="sub">上一轮结果：b_t=' + ui.runResult.budgetBt + "，incumbent S=" + Number(ui.runResult.incumbentS || 0).toFixed(4) + "，S* = " + Number(ui.runResult.sStar || 0).toFixed(4) +
            (ui.runResult.winnerPendingVersionId ? ' · <button class="btn btn-sm btn-primary" id="rp-promote-winner">晋升本轮优胜候选 #' + ui.runResult.winnerPendingVersionId + "</button>" : "") +
            '</div><pre style="font-size:11px;max-height:260px;overflow:auto">' + esc(JSON.stringify(ui.runResult.candidates || [], null, 2)) + "</pre>"
          : "") +
        "</div></div></div>" +

        // Card 2: Versions
        '<div class="card"><div class="card-head"><b>2. 版本谱系、晋升与回滚</b></div><div class="card-body" style="max-height:620px;overflow:auto">' +
        '<div style="display:flex;gap:6px;margin-bottom:8px"><input type="number" id="rb-to" placeholder="回滚目标版本ID（留空退父版）" style="flex:1"/><button class="btn btn-sm btn-danger" id="rb-btn">回滚谱系</button></div>' +
        '<table class="tbl" style="width:100%;font-size:12px"><thead><tr><th>ID</th><th>标签</th><th>状态</th><th>代</th><th>S</th><th>C</th><th>来源</th><th>操作</th></tr></thead><tbody>' +
        (versionsHtml || '<tr><td colspan="8" class="sub">暂无版本</td></tr>') + "</tbody></table>" +
        (activeEval.S !== undefined ? '<div class="sub" style="margin-top:6px">Active 版本 evolve S=' + activeEval.S + "</div>" : "") +
        svHtml + "</div></div>" +

        // Card 3: Manual genome candidate & preview
        '<div class="card"><div class="card-head"><b>3. 手动提案 / Genome 预览</b></div><div class="card-body">' +
        '<p class="sub">输入 JSON Merge Patch（仅允许声明式字段，禁止未知字段与越界值）。示例：{"envBootstrap":true,"toolOutputLimit":16000}</p>' +
        '<textarea id="mp-patch" rows="4" style="width:100%;font-family:monospace;font-size:12px">{"envBootstrap": true}</textarea>' +
        '<input id="mp-hyp" placeholder="改动假设 hypothesis" style="width:100%;margin-top:6px"/>' +
        '<div style="display:flex;gap:6px;margin-top:8px"><button class="btn btn-sm" id="mp-preview">预览 Diff 与门禁</button><button class="btn btn-sm btn-primary" id="mp-create">创建候选并评估</button></div>' +
        '<div id="mp-result" style="margin-top:8px">' +
        (ui.previewResult ? '<pre style="font-size:11px;max-height:220px;overflow:auto">' + esc(JSON.stringify(ui.previewResult, null, 2)) + "</pre>" : "") + "</div></div></div>" +

        // Card 4: History regularization & exploration
        '<div class="card"><div class="card-head"><b>4. RRSI 编辑历史与探索/剪枝（L_t / T_t / B_t）</b></div><div class="card-body">' +
        '<div style="margin-bottom:6px">停滞标志 stall：' + badge(hs.stall ? "STALL（触发探索指令）" : "正常", hs.stall ? "st-failed" : "st-completed") + "</div>" +
        '<div class="sub" style="margin:4px 0">已测组件 T_t：</div>' + compTags(hs.tried) +
        '<div class="sub" style="margin:6px 0 4px">未测组件 U_t：</div>' + compTags(hs.untried) +
        ((hs.directives || []).length ? '<div style="margin-top:8px;font-size:12px">' + hs.directives.map((x) => "<p>" + esc(x) + "</p>").join("") + "</div>" : "") +
        '<table class="tbl" style="width:100%;font-size:12px;margin-top:8px"><thead><tr><th>轮</th><th>组件</th><th>假设</th><th>ΔS</th><th>结果</th></tr></thead><tbody>' +
        (histHtml || '<tr><td colspan="5" class="sub">尚无历史编辑记录</td></tr>') + "</tbody></table>" +
        "</div></div>" +

        // Card 5: Harness2 refine
        '<div class="card"><div class="card-head"><b>5. Harness² 任务递归 Propose–Probe–Compose</b></div><div class="card-body">' +
        '<label class="field"><span>探针场景 scenario</span><select id="h2-sc">' + SCENARIOS.map((s) => '<option value="' + esc(s.v) + '">' + esc(s.t) + "</option>").join("") + "</select></label>" +
        '<label class="field"><span>当前任务 / 探针描述</span><textarea id="h2-inst" rows="2" style="width:100%" placeholder="例如：WAF 拦截了搜索参数的 script 标签与事件属性"></textarea></label>' +
        '<button class="btn btn-sm btn-primary" id="h2-run" style="margin-top:6px">执行精炼并生成经验 lessons</button>' +
        '<div id="h2-result" style="margin-top:8px">' +
        (ui.refineResult ? '<pre style="font-size:11px;max-height:240px;overflow:auto">' + esc(JSON.stringify({ versionId: ui.refineResult.versionId, adopted: ui.refineResult.adopted, lessonsAdded: ui.refineResult.lessonsAdded, evolveEval: ui.refineResult.evolveEval }, null, 2)) + "</pre>" : "") + "</div></div></div>" +

        // Card 6: Lessons & cases
        '<div class="card"><div class="card-head"><b>6. 经验库 Lessons 与评测集</b></div><div class="card-body" style="max-height:600px;overflow:auto">' +
        '<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:8px">' +
        '<select id="ls-comp">' + (d.components || ["prompt"]).map((c) => '<option value="' + esc(c) + '">' + esc(c) + "</option>").join("") + "</select>" +
        '<input id="ls-text" placeholder="输入经验 lesson 文本" style="flex:1;min-width:160px"/>' +
        '<button class="btn btn-sm btn-primary" id="ls-add">添加</button></div>' +
        (d.lessons || []).slice(0, 15).map((l) =>
          '<div style="font-size:12px;padding:5px 0;border-bottom:1px solid #3332"><code>' + esc(l.component) + '</code> [' + esc(l.status) + "] " + esc(l.lesson) + "</div>"
        ).join("") +
        '<hr style="margin:12px 0;border-color:#3333"/><b>评测用例（evolve / heldout 分离）</b>' +
        '<div class="sub" style="font-size:12px;margin:6px 0">共 ' + ui.cases.length + " 个用例：evolve " + ui.cases.filter((c) => c.suite === "evolve" && c.enabled !== 0).length + " · heldout " + ui.cases.filter((c) => c.suite === "heldout" && c.enabled !== 0).length + "</div>" +
        '<div style="display:flex;gap:6px;flex-wrap:wrap">' +
        '<button class="btn btn-sm" id="ev-active-evolve">评估当前 Active（evolve sim）</button>' +
        '<button class="btn btn-sm" id="ev-active-ho">评估当前 Active（heldout sim）</button></div>' +
        '<div id="ev-out" style="margin-top:8px;font-size:12px"></div>' +
        "</div></div></div>";

      bindEvents();
    }

    function bindEvents() {
      el.querySelector("#rsi-lid").onchange = async (ev) => {
        ui.lineageId = ev.target.value; ui.runKey = ""; ui.selectedVersion = null;
        await loadAll(); render();
      };
      el.querySelector("#rsi-reload").onclick = async () => { await loadAll(); render(); toast("已刷新"); };
      el.querySelector("#rsi-new-lin").onclick = async () => {
        const val = prompt("输入专家谱系 ID（例如 expert:hexbrain_bypass）：", "expert:hexbrain_bypass");
        if (!val || !val.trim()) return;
        ui.lineageId = val.trim(); ui.runKey = "";
        await loadAll();
        if (!ui.detail) {
          toast("该谱系尚未初始化，可点「创建 Run」自动初始化 H0 基线");
        }
        render();
      };
      el.querySelector("#rsi-autopromo").onchange = async (ev) => {
        try {
          await api("/business/rsi/lineages/" + encodeURIComponent(ui.lineageId) + "/auto-promote", { method: "PUT", body: { autoPromote: ev.target.checked } });
          toast("自动晋升设置已更新");
        } catch (e) { toast(e.message, "err"); }
      };

      const modeSel = el.querySelector("#rp-mode");
      modeSel.onchange = () => { el.querySelector("#rp-live-wrap").style.display = modeSel.value === "live" ? "" : "none"; };

      el.querySelector("#rp-create").onclick = async () => {
        const body = {
          lineageId: ui.lineageId, totalRounds: Number(el.querySelector("#rp-T").value || 5),
          kCandidates: Number(el.querySelector("#rp-k").value || 3), bMin: Number(el.querySelector("#rp-bmin").value || 1),
          bMax: Number(el.querySelector("#rp-bmax").value || 3), delta: Number(el.querySelector("#rp-delta").value || 0.01),
          promote: el.querySelector("#rp-promote").checked,
          useLlmProposer: el.querySelector("#rp-llmp").checked,
          useLlmCritic: el.querySelector("#rp-llmc").checked,
          mode: modeSel.value, liveTaskId: Number(el.querySelector("#rp-live-id").value || 0),
        };
        try {
          const r = await postJson("/business/rsi/runs", body);
          ui.runKey = r.data.runKey;
          toast("进化 run 已创建：" + ui.runKey);
          await loadAll(); ui.runKey = r.data.runKey; render();
        } catch (e) { toast("创建失败：" + e.message, "err"); }
      };

      const doStep = async (rounds) => {
        if (!ui.runKey) { toast("请先创建或选择 run"); return; }
        const box = el.querySelector("#rp-result");
        box.innerHTML = '<div class="loading">进化轮次运行中…</div>';
        try {
          const r = await postJson("/business/rsi/runs/" + encodeURIComponent(ui.runKey) + "/step", { rounds });
          const arr = (r.data && r.data.results) || [];
          if (arr.length) {
            const last = arr[arr.length - 1];
            ui.runResult = last;
          }
          await loadAll();
          render();
        } catch (e) { box.innerHTML = '<div class="sub">执行失败：' + esc(e.message) + "</div>"; }
      };
      el.querySelector("#rp-step").onclick = () => doStep(1);

      el.querySelector("#rp-existing").onchange = (ev) => { ui.runKey = ev.target.value; };
      el.querySelector("#rp-run").onclick = async () => {
        if (!ui.runKey) { toast("请先创建或选择 run"); return; }
        try {
          await postJson("/business/rsi/runs/" + encodeURIComponent(ui.runKey) + "/run", {});
          toast("后台连跑已启动，稍后点「刷新」查看进度与候选");
        } catch (e) { toast(e.message, "err"); }
      };
      el.querySelector("#rp-stop").onclick = async () => {
        if (!ui.runKey) return;
        try { await postJson("/business/rsi/runs/" + encodeURIComponent(ui.runKey) + "/stop", {}); toast("已请求停止"); await loadAll(); render(); }
        catch (e) { toast(e.message, "err"); }
      };

      const pw = el.querySelector("#rp-promote-winner");
      if (pw) pw.onclick = () => promoteVersion(ui.runResult.winnerPendingVersionId);

      async function promoteVersion(vid) {
        try {
          const r = await postJson("/business/rsi/versions/" + vid + "/promote", {});
          toast("晋升成功：版本 #" + (r.data.activeVersionId || vid));
          await loadAll(); render();
        } catch (e) { toast("晋升被拒绝：" + e.message, "err"); }
      }

      el.querySelectorAll("[data-vdet]").forEach((b) => {
        b.onclick = async () => {
          try {
            const r = await getJson("/business/rsi/versions/" + b.dataset.vdet);
            ui.selectedVersion = r.data.version;
            render();
          } catch (e) { toast(e.message, "err"); }
        };
      });
      el.querySelectorAll("[data-vprom]").forEach((b) => { b.onclick = () => promoteVersion(Number(b.dataset.vprom)); });

      el.querySelector("#rb-btn").onclick = async () => {
        const toVid = Number(el.querySelector("#rb-to").value || 0);
        try {
          const r = await postJson("/business/rsi/lineages/" + encodeURIComponent(ui.lineageId) + "/rollback", toVid > 0 ? { toVersionId: toVid } : {});
          toast("回滚完成：回到版本 #" + r.data.toVersionId);
          await loadAll(); render();
        } catch (e) { toast("回滚失败：" + e.message, "err"); }
      };

      el.querySelector("#mp-preview").onclick = async () => {
        try {
          const patch = JSON.parse(el.querySelector("#mp-patch").value || "{}");
          const r = await postJson("/business/rsi/versions/preview", { lineageId: ui.lineageId, patch, hypothesis: el.querySelector("#mp-hyp").value });
          ui.previewResult = r.data; render();
        } catch (e) { toast("预览失败：" + e.message, "err"); }
      };
      el.querySelector("#mp-create").onclick = async () => {
        try {
          const patch = JSON.parse(el.querySelector("#mp-patch").value || "{}");
          const r = await postJson("/business/rsi/versions", { lineageId: ui.lineageId, patch, hypothesis: el.querySelector("#mp-hyp").value || "手动提案", label: "UI 手动候选" });
          toast(r.data.status === "candidate" ? ("候选 #" + r.data.versionId + " 已创建并评估") : ("候选未通过门禁：" + (r.data.precheck || []).join("；")));
          await loadAll(); render();
        } catch (e) { toast("创建失败：" + e.message, "err"); }
      };

      el.querySelector("#h2-run").onclick = async () => {
        const instruction = el.querySelector("#h2-inst").value.trim() || "默认任务探针";
        try {
          const r = await postJson("/business/rsi/refine", { lineageId: ui.lineageId, scenario: el.querySelector("#h2-sc").value, instruction });
          ui.refineResult = r.data;
          await loadAll();
          toast("精炼完成，生成候选版本 #" + r.data.versionId + " 与经验 lessons");
          render();
        } catch (e) { toast("精炼失败：" + e.message, "err"); }
      };

      el.querySelector("#ls-add").onclick = async () => {
        const text = el.querySelector("#ls-text").value.trim();
        if (!text) { toast("请输入 lesson 内容"); return; }
        try {
          await postJson("/business/rsi/lessons", { lineageId: ui.lineageId, component: el.querySelector("#ls-comp").value, lesson: text });
          await loadAll(); render(); toast("经验已添加");
        } catch (e) { toast(e.message, "err"); }
      };

      const evalActive = async (split) => {
        const det = ui.detail || {};
        const av = det.lineage ? det.lineage.active_version_id : 0;
        if (!av) { toast("无 active 版本"); return; }
        const box = el.querySelector("#ev-out");
        box.textContent = "评估中…";
        try {
          const r = await postJson("/business/rsi/versions/" + av + "/evaluate", { split, mode: "sim" });
          box.innerHTML = "split=" + esc(split) + "：S = <b>" + Number(r.data.S).toFixed(4) + "</b>，C = " + (r.data.C ? Math.round(r.data.C) : "-") + "，missing = " + (r.data.missing || 0) + "（evalId #" + r.data.evalId + "）";
        } catch (e) { box.textContent = "评估失败：" + e.message; }
      };
      el.querySelector("#ev-active-evolve").onclick = () => evalActive("evolve");
      el.querySelector("#ev-active-ho").onclick = () => evalActive("heldout");
    }

    await loadAll();
    render();
    if (state.pageTimer) { clearInterval(state.pageTimer); state.pageTimer = null; }
  };
}
