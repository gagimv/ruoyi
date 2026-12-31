// 任务工作台视图（Console 战情详情布局：作战台 / 态势 / 产出 三级分组 + 会话作战台默认页）
// 所有业务接口与原有 10 个 Tab key 完整保留，新增 会话树 / 播报板 / 探索意图 / 探索链路 / 复测 / 凭据 等细项。

export const WB_GROUPS = [
  { key: "ops", label: "作战台" },
  { key: "situation", label: "态势" },
  { key: "output", label: "产出" },
];

export const WB_TABS = [
  { key: "chat", label: "会话", group: "ops" },
  { key: "broadcast", label: "播报板", group: "ops" },
  { key: "intercept", label: "拦截与审批", group: "ops" },
  { key: "overview", label: "概览", group: "situation" },
  { key: "intents", label: "探索意图", group: "situation" },
  { key: "graph", label: "探索链路", group: "situation" },
  { key: "assets", label: "资产与范围", group: "situation" },
  { key: "traffic", label: "流量", group: "situation" },
  { key: "coverage", label: "覆盖图", group: "situation" },
  { key: "settings", label: "设置", group: "situation" },
  { key: "findings", label: "问题", group: "output" },
  { key: "retests", label: "复测", group: "output" },
  { key: "artifacts", label: "证据附件", group: "output" },
  { key: "reports", label: "报告", group: "output" },
];

export function isValidWbTab(key) {
  return WB_TABS.some((t) => t.key === key);
}

export function groupForWbTab(key) {
  return (WB_TABS.find((t) => t.key === key) || WB_TABS[3]).group;
}

export function fmtCompactNum(n) {
  const v = Number(n) || 0;
  if (v >= 1_000_000) return (v / 1_000_000).toFixed(v >= 10_000_000 ? 0 : 1).replace(/\.0$/, "") + "M";
  if (v >= 1000) return (v / 1000).toFixed(v >= 10_000 ? 0 : 1).replace(/\.0$/, "") + "k";
  return String(Math.round(v));
}

export function parseBackendTime(ts) {
  if (ts == null || ts === "") return NaN;
  if (typeof ts === "number") return ts > 0 && ts < 1e11 ? ts * 1000 : ts;
  const s = String(ts).trim();
  if (!s) return NaN;
  if (/^\d{10,13}$/.test(s)) {
    const n = Number(s);
    return s.length <= 10 ? n * 1000 : n;
  }
  const iso = s.includes("T") ? s : s.replace(" ", "T");
  // 后端无时区后缀的时间字符串为 UTC（与 Date#toISOString 对齐），避免被当作本地时间偏移 8 小时
  const normalized = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(iso) && !/(?:Z|[+-]\d{2}:?\d{2})$/i.test(iso) ? iso + "Z" : iso;
  return Date.parse(normalized);
}

export function relTimeStr(ts) {
  const t = parseBackendTime(ts);
  if (!Number.isFinite(t)) return "";
  const sec = Math.max(0, (Date.now() - t) / 1000);
  if (sec < 60) return "刚刚";
  if (sec < 3600) return Math.floor(sec / 60) + " 分钟前";
  if (sec < 86400) return Math.floor(sec / 3600) + " 小时前";
  return Math.floor(sec / 86400) + " 天前";
}

export function intentBucket(state) {
  const s = String(state || "").toLowerCase();
  if (s === "done" || s === "completed") return "done";
  if (s === "claimed" || s === "running" || s === "executing") return "running";
  if (s === "open" || s === "pending" || s === "queued") return "open";
  if (s === "blocked" || s === "exhausted" || s === "stopped" || s === "failed" || s === "timeout") return "blocked";
  return "other";
}

export function filterWbIntents(intents, opts = {}) {
  const q = String(opts.q || "").trim().toLowerCase();
  const st = String(opts.state || "");
  const list = (intents || []).filter((i) => {
    if (st) {
      if (st === "deleted" ? i.state !== "deleted" : intentBucket(i.state) !== st) return false;
    }
    if (!q) return true;
    const hay = `${i.intentId} ${i.summary || ""} ${i.worker || ""} ${i.state || ""} ${i.stopReason || ""}`.toLowerCase();
    return hay.includes(q);
  });
  const sort = opts.sort || "id_desc";
  return list.sort((a, b) => {
    if (sort === "tokens_desc") return (Number(b.tokens) || 0) - (Number(a.tokens) || 0);
    if (sort === "id_asc") return (Number(a.intentId) || 0) - (Number(b.intentId) || 0);
    if (sort === "active_first") {
      const rank = { running: 0, open: 1, blocked: 2, other: 3, done: 4 };
      return (rank[intentBucket(a.state)] ?? 5) - (rank[intentBucket(b.state)] ?? 5) || (b.intentId - a.intentId);
    }
    return (Number(b.intentId) || 0) - (Number(a.intentId) || 0);
  });
}

export function activityCategory(a) {
  const k = String((a && a.kind) || "").toLowerCase();
  if (k.includes("goal")) return "goal";
  if (k.includes("finding") || k.includes("vuln")) return "finding";
  if (k.includes("fact") || k.includes("evidence")) return "fact";
  if (k.includes("hint") || k.includes("steer") || k.includes("message") || k.includes("broadcast")) return "hint";
  if (k.includes("intent") || k.includes("worker")) return "intent";
  return "system";
}

function parsePayload(a) {
  const p = a && a.payload;
  if (!p) return {};
  if (typeof p === "object") return p;
  try { return JSON.parse(p); } catch { return {}; }
}

export const BABEL_PROMPT_BANNER_TITLE = "巴别语翻译层已启用：任务提示词已重编码为 BabelTele 中间表示";

export function isBabelPromptActivity(a) {
  if (!a) return false;
  return String(a.kind || "").toLowerCase() === "babel_prompt" || String(a.message || "").includes("巴别语翻译层已启用");
}

export function babelPromptDetail(a) {
  const p = parsePayload(a);
  if (typeof p.detail === "string" && p.detail.trim()) return p.detail;
  const bg = typeof p.babelGoal === "string" ? p.babelGoal.trim() : "";
  const bd = typeof p.babelDesc === "string" ? p.babelDesc.trim() : "";
  if (!bg && !bd) return String(a?.message || BABEL_PROMPT_BANNER_TITLE);
  let out = "【说明】\n";
  if (bg) out += `目标（巴别语）：\n${bg}\n`;
  if (bg && bd) out += "\n";
  if (bd) out += `描述（巴别语）：\n${bd}`;
  return out;
}

export function babelPromptCardHtml(a, esc, fmtTime, open = true) {
  const title = String(a?.message || BABEL_PROMPT_BANNER_TITLE) || BABEL_PROMPT_BANNER_TITLE;
  const detail = babelPromptDetail(a);
  const p = parsePayload(a);
  const tier = p.tier ? `<span class="wb-babel-tier">${esc(String(p.tier))}</span>` : "";
  const ts = a && a.createTime && fmtTime ? `<span class="wb-babel-ts">${esc(fmtTime(a.createTime))}</span>` : "";
  return `<div class="wb-babel-item"><details class="wb-babel-card"${open ? " open" : ""}><summary class="wb-babel-sum"><span class="wb-babel-ico">💬</span><span class="wb-babel-title">${esc(title)}</span>${tier}</summary><div class="wb-babel-detail">${esc(detail)}</div></details><div class="wb-babel-meta">${ts}</div></div>`;
}

export function activityMatchesSession(sessionKey, a) {
  if (!sessionKey || sessionKey === "main" || sessionKey.startsWith("conv:")) return false;
  const p = parsePayload(a);
  const msg = String((a && a.message) || "");
  if (sessionKey.startsWith("intent:")) {
    const iid = Number(sessionKey.slice(7));
    if (!iid) return false;
    const pid = Number(p.intentId || p.intent_id || p.node_intent_id || 0);
    if (pid === iid) return true;
    return new RegExp("(?:意图\\s*#\\s*" + iid + "(?!\\d)|\\[intent\\s+#" + iid + "(?!\\d)\\]|#\\s*" + iid + "(?!\\d))", "i").test(msg);
  }
  const kind = String((a && a.kind) || "").toLowerCase();
  const actor = String((a && a.actor) || "").toLowerCase();
  if (sessionKey === "planner") {
    return actor.includes("planner") || kind === "babel_prompt" || /^(plan|goal|steer|autopilot|round)/.test(kind);
  }
  if (sessionKey === "system") {
    return actor === "system" || actor === "engine" || /^(engine_|llm_|task_|intercept_|scope_|approval_|credential_|config_)/.test(kind);
  }
  return false;
}

function stateIconMeta(st) {
  switch (intentBucket(st)) {
    case "done": return { sym: "✓", cls: "ok", label: "完成" };
    case "running": return { sym: "◌", cls: "run", label: "执行中" };
    case "open": return { sym: "○", cls: "open", label: "待领取" };
    case "blocked": return { sym: st === "exhausted" ? "⚡" : "✕", cls: "bad", label: st === "exhausted" ? "步数耗尽" : "受阻/停止" };
    default: return { sym: "⊘", cls: "mute", label: st || "已归档" };
  }
}

const KIND_LABELS = { goal: "目标", intent: "意图", fact: "事实", finding: "漏洞", hint: "提示", system: "系统" };
const KIND_BADGE = { goal: "tier", intent: "sev-medium", fact: "tier", finding: "sev-high", hint: "tier", system: "badge" };

function intentHintMatches(hint, iid) {
  const c = String((hint && hint.content) || "");
  return new RegExp("(?:意图\\s*#\\s*|[\\[#]\\s*intent\\s*#\\s*|\\[intent\\s*#)" + iid + "(?!\\d)", "i").test(c) || c.includes("意图#" + iid + "：");
}

export function createWorkbenchView(deps) {
  const {
    api, apiMultipart, apiStream, state, esc, badge, statusBadge, sevBadge, fmtTime, fmtSizeBytes, mdLite, dataTable,
    downloadWithAuth, openModal, closeModal, toast, openFindingDetail, openTrafficExchangeModal,
    openArtifactPreviewModal, openArtifactDataModal, llmChain, mountChatPanel, coverageGraphSvg, openWorkbench, hasPerm,
  } = deps;

  const intBadge = (s) => {
    const b = intentBucket(s);
    const cls = b === "done" ? "st-completed" : b === "running" ? "st-running" : b === "blocked" ? "st-failed" : "tier";
    const label = { open: "待领取", claimed: "执行中", running: "执行中", done: "已完成", blocked: "受阻", exhausted: "步数耗尽", stopped: "已停止", pending: "已挂起", deleted: "已删除" }[s] || s;
    return badge(label, cls);
  };

  return async function workbenchView(el, params = {}) {
    if (params.task) state.workbenchTask = Number(params.task);
    let tid = state.workbenchTask;
    if (!tid) {
      const list = await api("/business/task/list?pageSize=1");
      const first = (list.rows || [])[0];
      if (!first) {
        el.innerHTML = '<div class="card"><div class="card-body"><div class="empty">还没有任务，请先到「任务管理」创建一个。</div><button class="btn btn-primary" id="wb-go-tasks">前往任务列表</button></div></div>';
        el.querySelector("#wb-go-tasks").onclick = () => (location.hash = "#/tasks");
        return;
      }
      tid = first.taskId;
      state.workbenchTask = tid;
    }

    state.workbenchTab = params.tab && isValidWbTab(params.tab) ? params.tab : "chat";
    const mountSeq = (state._wbMountSeq = (state._wbMountSeq || 0) + 1);
    const alive = () => state._wbMountSeq === mountSeq && state.page === "workbench" && document.body.contains(el);

    let wb = null;
    let allActs = [];
    let convs = [];
    let retests = [];
    let retestsLoaded = false;
    let lastSeq = 0;
    let tabCleanup = null;
    let chatHandle = null;
    let sseCtrl = null;
    let lastSilentAt = 0;
    const ui = {
      intentPage: 1, intentSize: 12, intentQ: "", intentState: "", intentSort: "active_first",
      assetsQ: "", scopeFormOpen: false, assetFormOpen: false, ruleFormOpen: false,
      bcKind: "all", bcQ: "", bcDesc: true, bcAuto: true, bcLimit: 60,
      sessionKey: "main", convId: null, sessQ: "", sessFeedLimit: 120,
      graphQ: "", graphKinds: ["goal", "asset", "intent", "fact", "finding", "digest"], graphPerCol: 16, graphSel: 0,
      graphTx: 0, graphTy: 0, graphK: 1, graphInited: false,
      retestMode: "pending", retestSev: "",
      trafficLimit: 50, trafficMethod: "", trafficQ: "",
    };

    const syncHash = () => {
      const want = `#/workbench?task=${encodeURIComponent(tid)}&tab=${encodeURIComponent(state.workbenchTab)}`;
      if (location.hash !== want) history.replaceState(null, "", want);
    };

    // 首屏即时骨架：不必等待完整 workbench 聚合接口（远程库聚合需数秒至十几秒）即可看到页面结构与页签
    const renderInitialSkeleton = () => {
      if (!el || !document.body.contains(el)) return;
      const t0 = state.workbenchTab || "chat";
      const g = groupForWbTab(t0);
      const gHtml = WB_GROUPS.map((gr) => {
        const first = tabsForGroup(gr.key)[0].key;
        return '<button type="button" class="wb-group-btn' + (g === gr.key ? " active" : "") + '" data-init-tab="' + first + '">' + esc(gr.label) + "</button>";
      }).join("");
      const subHtml = tabsForGroup(g).map((t) =>
        '<button type="button" class="tab' + (t.key === t0 ? " active" : "") + '" data-init-tab="' + t.key + '">' + esc(t.label) + "</button>",
      ).join("");
      el.innerHTML =
        '<div class="wb-deck">' +
          '<div class="card wb-deck-head">' +
            '<div class="wb-tbar-row"><span class="btn btn-sm wb-back-btn" style="pointer-events:none">←</span><h1 class="wb-deck-title">任务 #' + Number(tid) + ' · 任务工作台</h1></div>' +
            '<div class="wb-skel-line" style="width:62%;margin:12px 0 8px"></div><div class="wb-skel-line" style="width:38%;margin-bottom:12px"></div>' +
            '<div class="wb-group-row">' + gHtml + "</div>" +
            '<div class="tabs wb-sub-tabs" id="wb-init-subtabs">' + subHtml + "</div>" +
          "</div>" +
          '<div class="card" style="margin-top:14px;padding:22px"><div class="loading">正在同步任务数据（目标 / 意图 / 会话 / 图谱），可先行点击切换页签…</div>' +
            '<div class="wb-skel-line" style="width:88%;margin-top:18px"></div><div class="wb-skel-line" style="width:74%;margin-top:10px"></div><div class="wb-skel-line" style="width:82%;margin-top:10px"></div></div>' +
        "</div>";
      const box = document.getElementById("wb-init-subtabs")?.parentElement || el;
      box.onclick = (ev) => {
        const b = ev.target.closest("[data-init-tab]");
        if (!b) return;
        state.workbenchTab = b.dataset.initTab;
        syncHash();
        renderInitialSkeleton();
      };
    };

    const modalOpen = () => Boolean(document.getElementById("modal-mask") || document.getElementById("hu-sheet-mask"));
    const noDirtyModal = () => {
      const m = document.getElementById("modal-mask");
      if (m) m.__dirty = () => false;
    };

    const act = async (fn, okMsg) => {
      try {
        const r = await fn();
        toast((r && r.msg) || okMsg || "操作成功");
        await load({ keepScroll: true });
        return r;
      } catch (e) {
        toast(e.message, "err");
        return null;
      }
    };

    // ---------------- 数据加载与实时流 ----------------
    const load = async (opts = {}) => {
      const keepScroll = opts.keepScroll !== false;
      const sy = window.scrollY;
      try {
        wb = (await Promise.race([
          api("/business/task/" + tid + "/workbench"),
          new Promise((_, rej) => setTimeout(() => rej(new Error("任务数据加载超时，请检查网络或后端状态后点击重试")), 60000)),
        ])).data;
      } catch (e) {
        if (!alive()) return;
        el.innerHTML = '<div class="card"><div class="card-body"><div class="error-card">' + esc(e.message) + '</div><div class="ops" style="margin-top:12px"><button class="btn btn-primary" id="wb-err-retry">重试</button><button class="btn" id="wb-err-back">返回任务列表</button></div></div></div>';
        const rb = el.querySelector("#wb-err-retry");
        const bb = el.querySelector("#wb-err-back");
        if (rb) rb.onclick = () => load({ keepScroll: false });
        if (bb) bb.onclick = () => (location.hash = "#/tasks");
        return;
      }
      if (!wb || !alive()) return;
      const wbActs = wb.activities || [];
      const minWbSeq = wbActs.length ? Math.min(...wbActs.map((a) => Number(a.seq) || 0)) : 0;
      const [actRes, convRes] = await Promise.all([
        api("/business/activity/list?taskId=" + tid + "&since=" + Math.max(0, minWbSeq - 350) + "&limit=500").catch(() => ({ data: [] })),
        api("/business/conversations?taskId=" + tid + "&limit=50").catch(() => ({ data: [] })),
      ]);
      const otherActs = (actRes && (actRes.data || actRes.rows)) || [];
      const map = new Map();
      for (const a of [...wbActs, ...otherActs]) {
        if (a && a.seq != null) map.set(a.seq, a);
      }
      allActs = [...map.values()].sort((a, b) => (b.seq || 0) - (a.seq || 0)).slice(0, 600);
      lastSeq = allActs.reduce((m, a) => Math.max(m, Number(a.seq) || 0), lastSeq);
      convs = (convRes && convRes.data) || [];
      if (!ui.convId) {
        ui.convId = (wb.conversation && wb.conversation.conversationId) || (convs[0] && convs[0].conversationId) || null;
      }
      renderAll();
      if (keepScroll) window.scrollTo(0, sy);
      if (!sseCtrl || sseCtrl.signal.aborted) startStream();
    };

    const startStream = () => {
      if (sseCtrl) { try { sseCtrl.abort(); } catch {} }
      sseCtrl = new AbortController();
      state.sseAbort = sseCtrl;
      apiStream("/business/task/" + tid + "/activity/stream?since=" + lastSeq, {
        method: "GET",
        signal: sseCtrl.signal,
        onEvent: (ev, data) => {
          if (ev !== "activity" || !alive() || !wb) return;
          const arr = (Array.isArray(data) ? data : [data]).filter((a) => a && a.seq != null && Number(a.seq) > 0);
          if (!arr.length) return;
          let added = 0;
          for (const a of arr) {
            if (allActs.some((x) => x.seq === a.seq)) continue;
            allActs.unshift(a);
            added++;
          }
          if (!added) return;
          allActs.sort((x, y) => (y.seq || 0) - (x.seq || 0));
          if (allActs.length > 600) allActs.length = 600;
          lastSeq = allActs.reduce((m, a) => Math.max(m, Number(a.seq) || 0), lastSeq);
          if (state.workbenchTab === "broadcast" && ui.bcAuto && !modalOpen()) {
            const list = document.getElementById("wb-bc-list");
            const nearTop = ui.bcDesc ? window.scrollY < 240 : true;
            if (list && nearTop) list.innerHTML = broadcastItemsHtml();
            else {
              const pill = document.getElementById("wb-bc-live-pill");
              if (pill) { pill.style.display = "inline-flex"; pill.textContent = "● 收到 " + added + " 条新播报 · 点击查看"; }
            }
          } else if (state.workbenchTab === "chat" && ui.sessionKey !== "main" && !ui.sessionKey.startsWith("conv:") && !modalOpen()) {
            renderVirtualSessionFeedOnly(true);
          }
        },
      }).catch((e) => {
        if (e && e.name !== "AbortError" && state.page === "workbench") {
          sseCtrl = null;
        }
      });
    };

    let metaPollBusy = false;
    const silentRefreshMeta = async () => {
      if (!alive() || !wb || metaPollBusy || document.hidden || modalOpen()) return;
      const now = Date.now();
      if (now - lastSilentAt < 8000) return;
      lastSilentAt = now;
      metaPollBusy = true;
      try {
        // 轻量轮询单任务信息，避免每几秒重复拉取 500KB 的完整 workbench 负载拖垮远程数据库
        const fresh = (await api("/business/task/" + tid)).data;
        if (!alive() || !fresh || !fresh.task) return;
        wb.task = fresh.task;
        if (Array.isArray(fresh.goals)) wb.goals = fresh.goals;
        const merged = { ...wb, task: fresh.task };
        const live = document.getElementById("wb-head-live");
        if (live) live.innerHTML = headerLiveHtml(merged);
        const slot = document.querySelector(".wb-status-slot");
        if (slot) slot.innerHTML = statusBadge(fresh.task.status);
        const pctl = document.getElementById("wb-primary-ctl");
        const pkNext = primaryControlKey(merged);
        if (pctl && pctl.dataset.pk !== pkNext) {
          const map = { pause: ["wb-pause", "❚❚ 暂停"], resume: ["wb-resume", "▶ 恢复"], restart: ["wb-restart", "↻ 原地重启"], start: ["wb-start", "▶ 启动引擎"] };
          pctl.dataset.pk = pkNext;
          pctl.dataset.src = map[pkNext][0];
          pctl.textContent = map[pkNext][1];
          pctl.className = pkNext === "pause" ? "btn wb-primary-ctl" : "btn btn-primary wb-primary-ctl";
        }
        const lp = document.getElementById("wb-llm-pill");
        if (lp) lp.classList.toggle("is-bad", Boolean((wb.llm && wb.llm.chainExhausted) || /exhausted|chain_exhausted/i.test(String(fresh.task.stopReason || ""))));
      } catch {} finally { metaPollBusy = false; }
    };

    // ---------------- 顶部工具栏与分组 Tab ----------------
    const llmPillInfo = (d) => {
      const llm = d.llm || {};
      const t = d.task || {};
      const exhausted = Boolean(llm.chainExhausted || /chain_exhausted/i.test(String(t.stopReason || "")));
      const chain = Array.isArray(llm.profileIds) ? llm.profileIds : [];
      const active = llm.bound && llm.bound.profileName ? llm.bound.profileName : "";
      const activeItem = Array.isArray(llm.chain) ? llm.chain.find((x) => String(x.profileId || x.id) === String(llm.activeProfileId || llm.boundProfileId)) : null;
      const label = exhausted ? "配置链已耗尽" : (active || (activeItem && (activeItem.profileName || activeItem.name)) || (llm.bound ? "已绑定配置" : "按角色路由"));
      const backups = chain.length > 1 ? "+" + (chain.length - 1) : "";
      return { label, backups, exhausted };
    };

    const headerLiveHtml = (d) => {
      const t = d.task || {};
      const e = d.engine || {};
      const b = d.budget || {};
      const round = e.round ?? t.engineRounds ?? 0;
      return (
        '<span class="wb-live-item">引擎 ' + badge(e.paused ? "已暂停" : (e.running ? (e.phase || "运行中") : "空闲"), e.running && !e.paused ? "st-completed" : "tier") + "</span>" +
        '<span class="wb-live-item">轮次 <b class="mono">' + round + " / " + (t.maxRounds ?? 80) + '</b></span>' +
        '<span class="wb-live-item">Token <b class="mono" title="' + esc(String(t.tokensUsed ?? b.tokensUsed ?? 0)) + '">' + fmtCompactNum(t.tokensUsed ?? b.tokensUsed ?? 0) + "</b></span>" +
        (b.tokenBudget > 0 ? '<span class="wb-live-item">预算 ' + badge(Math.round((b.ratio || 0) * 100) + "%", b.exceeded ? "st-failed" : "tier") + "</span>" : "") +
        ((d.sourceTasks || []).length ? '<span class="wb-live-item">来源 ' + d.sourceTasks.map((s) => '<button class="wb-link-chip" data-wb-src="' + Number(s.taskId) + '" title="' + esc(s.taskName || "") + '">#' + Number(s.taskId) + "</button>").join(" ") + "</span>" : "")
      );
    };

    const primaryControlKey = (d) => {
      const t = d.task || {};
      const e = d.engine || {};
      const st = String(t.status || "");
      if (st === "running" && !e.paused && !t.paused) return "pause";
      if (st === "paused" || e.paused) return "resume";
      if (["failed", "stopped", "timeout", "done"].includes(st)) return "restart";
      return "start";
    };

    const tabCountBadge = (k) => {
      if (!wb) return "";
      if (k === "intercept") {
        const n = (wb.pendingApprovals || []).length;
        return '<span class="wb-tab-cnt"' + (n ? "" : ' style="display:none"') + ">" + n + "</span>";
      }
      if (k === "findings") return '<span class="wb-tab-cnt">' + (wb.findings || []).length + "</span>";
      if (k === "intents") return '<span class="wb-tab-cnt">' + (wb.intents || []).length + "</span>";
      return "";
    };

    const tabsForGroup = (g) => WB_TABS.filter((t) => t.group === g).map((t) => ({ key: t.key, label: t.label }));

    const renderTabStripHtml = () => {
      const cur = state.workbenchTab;
      const g = groupForWbTab(cur);
      const gHtml = WB_GROUPS.map((gr) => {
        const first = tabsForGroup(gr.key)[0].key;
        return '<button type="button" class="wb-group-btn' + (g === gr.key ? " active" : "") + '" data-wb-group="' + gr.key + '" data-goto="' + first + '">' + gr.label + "</button>";
      }).join("");
      const subHtml = tabsForGroup(g).map((t) =>
        '<button type="button" role="tab" aria-selected="' + (t.key === cur ? "true" : "false") + '" class="tab' + (t.key === cur ? " active" : "") + '" data-wbtab="' + t.key + '">' + esc(t.label) + tabCountBadge(t.key) + "</button>",
      ).join("");
      return { gHtml, subHtml };
    };

    const headerHtml = () => {
      const d = wb;
      const t = d.task || {};
      const pk = primaryControlKey(d);
      const primaryMap = {
        pause: { src: "wb-pause", label: "暂停", icon: "❚❚", cls: "btn" },
        resume: { src: "wb-resume", label: "恢复", icon: "▶", cls: "btn btn-primary" },
        restart: { src: "wb-restart", label: t.status === "done" ? "原地重启" : "原地重启", icon: "↻", cls: "btn btn-primary" },
        start: { src: "wb-start", label: "启动引擎", icon: "▶", cls: "btn btn-primary" },
      };
      const pm = primaryMap[pk];
      const li = llmPillInfo(d);
      const stopReason = String(t.stopReason || "");
      const showErr = Boolean(stopReason) && (li.exhausted || /error|fail|exhaust|失败|耗尽/i.test(stopReason) || t.status === "failed");
      const goals = d.goals || [];
      const met = goals.filter((g) => g.goalMet).length;
      const goalTxt = t.goal || t.description || goals[0]?.title || "未填写任务目标";
      return (
        '<div class="card wb-deck-head" id="wb-deck-head">' +
          '<div class="wb-tbar-row">' +
            '<button type="button" class="btn btn-sm wb-back-btn" id="wb-back" title="返回任务列表">←</button>' +
            '<h1 class="wb-deck-title" title="' + esc(t.taskName || "") + '">#' + Number(t.taskId) + " " + esc(t.taskName || "未命名任务") + "</h1>" +
            (t.target ? '<span class="wb-target-tag mono" title="' + esc(t.target) + '">' + esc(t.target) + "</span>" : "") +
            '<span class="wb-status-slot">' + statusBadge(t.status) + "</span>" +
            '<div class="wb-tbar-actions">' +
              '<button type="button" class="btn btn-sm wb-llm-pill' + (li.exhausted ? " is-bad" : "") + '" id="wb-llm-pill" title="查看或切换任务 LLM 配置链"><span id="wb-llm-pill-label">' + esc(li.label) + "</span>" + (li.backups ? '<span class="wb-llm-bak">' + li.backups + "</span>" : "") + "</button>" +
              '<button type="button" class="btn btn-sm" id="wb-plan-btn" title="调整方向、注入纠偏或全员广播">规划纠偏</button>' +
              '<button type="button" class="btn btn-sm" id="wb-autopilot" title="开启自主推进（停滞自动重规划、目标未达成不收尾）">自主推进</button>' +
              '<button type="button" class="' + pm.cls + ' wb-primary-ctl" id="wb-primary-ctl" data-pk="' + pk + '" data-src="' + pm.src + '" title="' + pm.label + '">' + pm.icon + " " + pm.label + "</button>" +
              '<div class="wb-more-wrap">' +
                '<button type="button" class="btn btn-sm btn-icon" id="wb-more-btn" aria-expanded="false" title="更多任务操作">⋯</button>' +
                '<div class="wb-more-menu" id="wb-more-menu" style="display:none">' +
                  '<button type="button" class="btn btn-sm" id="wb-start">启动引擎</button>' +
                  '<button type="button" class="btn btn-sm" id="wb-pause">暂停</button>' +
                  '<button type="button" class="btn btn-sm" id="wb-resume">恢复</button>' +
                  '<button type="button" class="btn btn-sm btn-danger-ghost" id="wb-stop">停止引擎</button>' +
                  '<button type="button" class="btn btn-sm" id="wb-restart">原地重启</button>' +
                  '<button type="button" class="btn btn-sm" id="wb-menu-plan">计划评审 / 编排</button>' +
                  '<button type="button" class="btn btn-sm" id="wb-menu-sideq">旁路提问</button>' +
                  '<button type="button" class="btn btn-sm" id="wb-refresh-head">刷新数据</button>' +
                  '<button type="button" class="btn btn-sm" id="wb-archive">归档任务</button>' +
                  '<button type="button" class="btn btn-sm btn-danger" id="wb-delete">删除任务</button>' +
                "</div>" +
              "</div>" +
              '<button type="button" class="btn btn-sm wb-cfg-btn' + (state.workbenchTab === "settings" ? " is-on" : "") + '" id="wb-cfg-btn" title="任务设置">⚙ 设置</button>' +
            "</div>" +
          "</div>" +
          '<div class="wb-goal-line"><span class="wb-goal-lbl">目标</span><span class="wb-goal-text" id="wb-goal-text" title="点击展开/收起完整目标">' + esc(goalTxt) + "</span><span class=\"wb-goal-meta mono\">目标达成 " + met + "/" + goals.length + ' · 进度 ' + (t.progress ?? 0) + '%</span></div>' +
          '<div class="meta-row wb-live-row" id="wb-head-live">' + headerLiveHtml(d) + "</div>" +
          (showErr
            ? '<div class="wb-stop-banner" id="wb-stop-banner"><div class="wb-stop-main"><b>停止原因</b><span class="wb-stop-text" id="wb-stop-text">' + esc(stopReason) + "</span></div><div class=\"ops\"><button type=\"button\" class=\"btn btn-xs\" id=\"wb-stop-toggle\">展开</button><button type=\"button\" class=\"btn btn-xs btn-primary\" id=\"wb-fix-llm\">修复 LLM 配置链</button></div></div>"
            : "") +
          '<div class="wb-group-row" id="wb-group-row">' + renderTabStripHtml().gHtml + '<button type="button" class="wb-chat-full-link" id="wb-open-chat-full" title="在新页面打开完整对话工作台">打开完整对话 ↗</button></div>' +
          '<div class="tabs wb-sub-tabs" id="wb-sub-tabs" role="tablist">' + renderTabStripHtml().subHtml + "</div>" +
        "</div>"
      );
    };

    const bindHeader = () => {
      const byId = (id) => document.getElementById(id);
      const back = byId("wb-back");
      if (back) back.onclick = () => (location.hash = "#/tasks");
      const goalTxt = byId("wb-goal-text");
      if (goalTxt) goalTxt.onclick = () => goalTxt.classList.toggle("expanded");
      const moreBtn = byId("wb-more-btn");
      const moreMenu = byId("wb-more-menu");
      if (moreBtn && moreMenu) {
        moreBtn.onclick = (ev) => {
          ev.stopPropagation();
          const open = moreMenu.style.display === "none";
          moreMenu.style.display = open ? "block" : "none";
          moreBtn.setAttribute("aria-expanded", open ? "true" : "false");
        };
        moreMenu.onclick = () => {
          moreMenu.style.display = "none";
          if (moreBtn) moreBtn.setAttribute("aria-expanded", "false");
        };
      }
      const pctl = byId("wb-primary-ctl");
      if (pctl) pctl.onclick = () => {
        const src = byId(pctl.dataset.src || "");
        if (src) src.click();
      };
      const runAct = async (fn, okMsg) => act(fn, okMsg);
      const bind = (id, fn) => { const b = byId(id); if (b) b.onclick = fn; };
      bind("wb-start", () => runAct(() => api("/business/task/" + tid + "/start", { method: "POST" }), "引擎已启动"));
      bind("wb-autopilot", () => runAct(() => api("/business/task/" + tid + "/autopilot", { method: "POST" }), "autopilot 已启动"));
      bind("wb-pause", () => runAct(() => api("/business/task/" + tid + "/engine/pause", { method: "POST" }), "已暂停"));
      bind("wb-resume", () => runAct(() => api("/business/task/" + tid + "/engine/resume", { method: "POST" }), "已恢复"));
      bind("wb-stop", () => { if (confirm("确认向任务 #" + tid + " 发送停止信号？")) runAct(() => api("/business/task/" + tid + "/engine/stop", { method: "POST" }), "已发送停止信号"); });
      bind("wb-restart", () => { if (confirm("原地重启任务 #" + tid + "（保留图谱与发现，重置预算继续执行）？")) runAct(() => api("/business/task/" + tid + "/restart", { method: "POST", body: { autopilot: true } }), "已原地重启"); });
      bind("wb-archive", () => { if (confirm("归档任务 #" + tid + "？")) runAct(() => api("/business/task/control/batch", { method: "POST", body: { action: "archive", taskIds: [tid] } }), "已归档"); });
      bind("wb-refresh-head", () => load({ keepScroll: true }).then(() => toast("已刷新")));
      bind("wb-delete", async () => {
        if (!confirm("确认删除任务 #" + tid + " 及其关联数据？")) return;
        try {
          await api("/business/task/control/batch", { method: "POST", body: { action: "delete", taskIds: [tid] } });
          toast("已删除");
          location.hash = "#/tasks";
        } catch (e) { toast(e.message, "err"); }
      });
      bind("wb-llm-pill", openLlmModal);
      bind("wb-plan-btn", () => openSteerModal("steer"));
      bind("wb-menu-plan", () => openSteerModal("plan"));
      bind("wb-menu-sideq", openSideQuestionModal);
      bind("wb-cfg-btn", () => switchTab("settings"));
      bind("wb-open-chat-full", () => (location.hash = "#/chat?task=" + encodeURIComponent(tid)));
      bind("wb-fix-llm", openLlmModal);
      bind("wb-stop-toggle", () => {
        const s = byId("wb-stop-text");
        const b = byId("wb-stop-toggle");
        if (s && b) { s.classList.toggle("expanded"); b.textContent = s.classList.contains("expanded") ? "收起" : "展开"; }
      });
      const gr = byId("wb-group-row");
      if (gr) gr.onclick = (ev) => {
        const b = ev.target.closest("[data-goto]");
        if (b) switchTab(b.dataset.goto);
      };
      const st = byId("wb-sub-tabs");
      if (st) st.onclick = (ev) => {
        const b = ev.target.closest("[data-wbtab]");
        if (b) switchTab(b.dataset.wbtab);
      };
      const liveEl = byId("wb-head-live");
      if (liveEl) liveEl.onclick = (ev) => {
        const b = ev.target.closest("[data-wb-src]");
        if (b) openWorkbench(Number(b.dataset.wbSrc));
      };
    };

    const switchTab = (next) => {
      if (!isValidWbTab(next)) return;
      const prevGroup = groupForWbTab(state.workbenchTab);
      state.workbenchTab = next;
      syncHash();
      const nextGroup = groupForWbTab(next);
      if (prevGroup !== nextGroup) {
        const strip = renderTabStripHtml();
        const gr = document.getElementById("wb-group-row");
        const st = document.getElementById("wb-sub-tabs");
        if (gr) gr.innerHTML = strip.gHtml + '<button type="button" class="wb-chat-full-link" id="wb-open-chat-full">打开完整对话 ↗</button>';
        if (st) st.innerHTML = strip.subHtml;
        bindHeader();
      } else {
        const deck = document.getElementById("wb-deck-head");
        if (deck) {
          deck.querySelectorAll("[data-wbtab]").forEach((b) => {
            const on = b.dataset.wbtab === next;
            b.classList.toggle("active", on);
            b.setAttribute("aria-selected", on ? "true" : "false");
          });
          const cfg = document.getElementById("wb-cfg-btn");
          if (cfg) cfg.classList.toggle("is-on", next === "settings");
        }
      }
      renderTab();
    };

    // ---------------- Hero / 页签容器 ----------------
    const renderAll = () => {
      cleanupTab();
      if (!wb) return;
      el.innerHTML = '<div class="wb-deck">' + headerHtml() + '<div id="wb-tab" class="wb-tab"></div></div>';
      bindHeader();
      renderTab();
    };

    const cleanupTab = () => {
      if (chatHandle) {
        try { chatHandle.destroy && chatHandle.destroy(); } catch {}
        chatHandle = null;
      }
      if (tabCleanup) {
        try { tabCleanup(); } catch {}
        tabCleanup = null;
      }
    };

    const renderTab = () => {
      cleanupTab();
      const box = document.getElementById("wb-tab");
      if (!box || !wb) return;
      const tab = state.workbenchTab;
      if (tab === "chat") renderWbChat(box);
      else if (tab === "broadcast") renderWbBroadcast(box);
      else if (tab === "overview") renderWbOverview(box);
      else if (tab === "intents") renderWbIntents(box);
      else if (tab === "graph") renderWbGraph(box);
      else if (tab === "assets") renderWbAssets(box);
      else if (tab === "findings") renderWbFindings(box);
      else if (tab === "retests") renderWbRetests(box);
      else if (tab === "artifacts") renderWbArtifacts(box);
      else if (tab === "traffic") renderWbTraffic(box);
      else if (tab === "coverage") renderWbCoverage(box);
      else if (tab === "intercept") renderWbIntercept(box);
      else if (tab === "reports") renderWbReports(box);
      else if (tab === "settings") renderWbSettings(box);
      const cfg = document.getElementById("wb-cfg-btn");
      if (cfg) cfg.classList.toggle("is-on", tab === "settings");
    };

    // ---------------- 会话作战台（默认页，对标 Console Sessions） ----------------
    const sessionStatusMeta = (s) => stateIconMeta(s);

    const renderSessionTreeHtml = () => {
      const t = wb.task || {};
      const b = wb.budget || {};
      const tokensTotal = Number(t.tokensUsed ?? b.tokensUsed ?? 0) || 0;
      const q = ui.sessQ.trim().toLowerCase();
      const activeCls = (k) => (ui.sessionKey === k || (k === "main" && ui.sessionKey.startsWith("conv:") && ui.convId && ui.sessionKey === "conv:" + ui.convId) ? " active" : "");
      const convItems = convs.slice(0, 12).map((c, idx) => {
        const k = "conv:" + c.conversationId;
        const on = ui.sessionKey === k || (ui.sessionKey === "main" && String(ui.convId) === String(c.conversationId) && idx === 0);
        return '<button type="button" class="wb-sess-item sub-item' + (on ? " active" : "") + '" data-skey="' + k + '" title="' + esc(c.title || "") + '"><span class="wb-sess-title">' + (c.pinned ? "★ " : "") + esc(c.title || ("会话 " + (idx + 1))) + '</span><span class="wb-sess-meta">' + (c.messageCount ?? "") + "</span></button>";
      }).join("");
      const filtered = filterWbIntents(wb.intents || [], { q: ui.sessQ, sort: "active_first" }).slice(0, 80);
      const workerItems = filtered.map((it) => {
        const m = sessionStatusMeta(it.state);
        const live = intentBucket(it.state) === "running" || intentBucket(it.state) === "open";
        return '<button type="button" class="wb-sess-item' + activeCls("intent:" + it.intentId) + '" data-skey="intent:' + it.intentId + '" title="' + esc(it.summary) + '">' +
          '<span class="wb-sess-ico ' + m.cls + '">' + m.sym + "</span><code class=\"wb-sess-id\">#" + it.intentId + "</code>" +
          '<span class="wb-sess-title">' + esc(it.summary || "未命名意图") + "</span>" + (live ? '<span class="wb-live-dot" title="活跃"></span>' : "") + "</button>";
      }).join("");

      return (
        '<div class="wb-sess-tree-head"><div><b>会话列表</b><span class="wb-sess-live">' + ((wb.engine || {}).running ? "● Live" : "○ 已停止") + "</span></div>" +
        '<div class="wb-sess-tokens">任务 Token <b class="mono">' + fmtCompactNum(tokensTotal) + '</b>' + (b.tokenBudget > 0 ? ' <span class="sub">/ 预算 ' + fmtCompactNum(b.tokenBudget) + "</span>" : "") + "</div></div>" +
        '<div class="wb-sess-search"><input id="wb-sess-q" value="' + esc(ui.sessQ) + '" placeholder="筛选 Worker / 会话 / #ID"/></div>' +
        '<div class="wb-sess-scroll">' +
          '<div class="wb-sess-group-title"><span>👤 主 Agent</span><button type="button" class="btn btn-xs" data-wb-act="new-conv">＋ 新建</button></div>' +
          (convs.length ? convItems : '<button type="button" class="wb-sess-item' + activeCls("main") + '" data-skey="main"><span class="wb-sess-title">主 Agent · 会话</span></button>') +
          '<div class="wb-sess-group-title"><span>🧠 规划 Planner</span></div>' +
          '<button type="button" class="wb-sess-item' + activeCls("planner") + '" data-skey="planner"><span class="wb-sess-ico run">◈</span><span class="wb-sess-title">规划 Planner · 态势研判</span></button>' +
          '<div class="wb-sess-group-title"><span>🛡 系统审计</span></div>' +
          '<button type="button" class="wb-sess-item' + activeCls("system") + '" data-skey="system"><span class="wb-sess-ico mute">≡</span><span class="wb-sess-title">系统事件 · LLM 故障转移</span></button>' +
          '<div class="wb-sess-group-title"><span>📡 Workers（' + (wb.intents || []).length + "）</span></div>" +
          (workerItems || '<div class="empty" style="padding:14px">无匹配 Worker</div>') +
        "</div>"
      );
    };

    const virtualFeedItems = (skey) => {
      const rows = [];
      const acts = allActs.filter((a) => activityMatchesSession(skey, a) && !isBabelPromptActivity(a));
      for (const a of acts) {
        const cat = activityCategory(a);
        rows.push({ kind: "act", ts: a.createTime, actor: a.actor || "system", title: KIND_LABELS[cat] || a.kind, text: a.message || "", seq: a.seq, raw: a });
      }
      if (skey === "planner") {
        for (const h of wb.hints || []) {
          if (h.kind === "intent") continue;
          rows.push({ kind: "hint", ts: h.createTime, actor: h.actor || "operator", title: h.kind === "steer" ? "纠偏" : "广播/提示", text: h.content || "", raw: h });
        }
      } else if (skey.startsWith("intent:")) {
        const iid = Number(skey.slice(7));
        for (const h of (wb.hints || []).filter((x) => x.kind === "intent" && intentHintMatches(x, iid))) {
          const cleaned = String(h.content || "").replace(/^意图#\d+[：:]\s*/, "");
          rows.push({ kind: "hint", ts: h.createTime, actor: h.actor || "operator", title: "操作员指令", text: cleaned, raw: h });
        }
      }
      rows.sort((x, y) => String(x.ts || "").localeCompare(String(y.ts || "")));
      return rows.slice(-ui.sessFeedLimit);
    };

    const virtualFeedHtml = (skey, babelOpen = true) => {
      const rows = virtualFeedItems(skey);
      let babelTop = "";
      if (skey === "planner") {
        const bActs = allActs.filter((a) => activityMatchesSession("planner", a) && isBabelPromptActivity(a));
        if (bActs.length) {
          const latest = bActs[bActs.length - 1];
          babelTop = babelPromptCardHtml(latest, esc, fmtTime, babelOpen);
        }
      }
      if (!rows.length) {
        return babelTop + '<div class="empty wb-sess-empty">暂无该会话的执行记录；任务运行后这里会实时显示动作、思考与指令回执。</div>';
      }
      const out = rows.map((r) => {
        if (r.kind === "hint") {
          return '<div class="wb-msg mine"><div class="wb-msg-meta"><b>' + esc(r.actor) + '</b> · ' + esc(fmtTime(r.ts)) + '</div><div class="wb-bubble">' + esc(r.text) + "</div></div>";
        }
        const isErr = /fail|error|exhaust|blocked|失败|错误/i.test(r.title + r.text);
        return '<div class="wb-msg bot' + (isErr ? " is-err" : "") + '"><div class="wb-msg-meta"><span class="badge tier">' + esc(r.title) + '</span> <b>' + esc(r.actor) + '</b><span class="mono">' + esc(fmtTime(r.ts)) + "</span></div><div class=\"wb-bubble\">" + esc(r.text) + "</div></div>";
      }).join("");
      return babelTop + out;
    };

    const renderVirtualSessionFeedOnly = (stickBottom = false) => {
      const feed = document.getElementById("wb-virt-feed");
      if (!feed || !wb) return;
      const nearBottom = feed.scrollHeight - feed.scrollTop - feed.clientHeight < 100;
      const curCard = feed.querySelector(".wb-babel-card");
      feed.innerHTML = virtualFeedHtml(ui.sessionKey, curCard ? curCard.open : true);
      if (stickBottom && nearBottom) feed.scrollTop = feed.scrollHeight;
    };

    const renderWbChat = (box) => {
      const skey = ui.sessionKey;
      const isMain = skey === "main" || skey.startsWith("conv:");
      let title = "主 Agent · 会话";
      let subBadges = '<span class="badge st-completed">可交互</span>';
      if (skey.startsWith("conv:")) {
        const cid = Number(skey.slice(4));
        ui.convId = cid;
        const c = convs.find((x) => Number(x.conversationId) === cid);
        title = (c && c.title) || ("会话 #" + cid);
      } else if (skey.startsWith("intent:")) {
        const iid = Number(skey.slice(7));
        const it = (wb.intents || []).find((x) => Number(x.intentId) === iid);
        title = "Worker #" + iid;
        subBadges = it ? intBadge(it.state) + badge("Token " + fmtCompactNum(it.tokens || 0), "tier") : badge("意图不存在", "tier");
      } else if (skey === "planner") {
        title = "规划 Planner · 态势研判";
        subBadges = badge("Planner", "tier") + (allActs.some((a) => isBabelPromptActivity(a)) ? badge("巴别语已启用", "st-completed") : "");
      } else if (skey === "system") {
        title = "系统审计 · 事件流";
        subBadges = badge("只读审计", "tier");
      }

      const composerHtml = isMain
        ? ""
        : '<div class="wb-virt-composer">' +
          (skey === "planner" || skey === "system"
            ? '<select id="wb-vc-mode"><option value="steer">注入纠偏</option><option value="broadcast">全员广播</option></select>'
            : "") +
          '<textarea id="wb-vc-input" rows="2" placeholder="' +
            (skey.startsWith("intent:") ? "给 " + esc(title) + " 发送执行指令（下一轮执行前注入）…" : "输入纠偏 / 方向调整，注入下一轮规划…") + '"></textarea>' +
          '<button type="button" class="btn btn-primary" id="wb-vc-send">发送 ↑</button></div>';

      box.innerHTML =
        '<div class="wb-sess-layout">' +
          '<aside class="card wb-sess-side" id="wb-sess-side">' + renderSessionTreeHtml() + "</aside>" +
          '<section class="card wb-sess-main">' +
            '<div class="wb-sess-head"><div class="wb-sess-head-l"><b>' + esc(title) + "</b>" +
              '<button type="button" class="btn btn-xs" data-wb-act="side-q">旁路提问</button>' +
              (isMain ? '<button type="button" class="btn btn-xs" data-wb-proxy="chat-mention-btn">@ 提及</button><button type="button" class="btn btn-xs" data-wb-proxy="chat-upload-btn">📎 附件</button>' : "") +
              (skey.startsWith("intent:") ? '<button type="button" class="btn btn-xs" data-intent-detail="' + Number(skey.slice(7)) + '">意图详情</button><button type="button" class="btn btn-xs" data-intent-rerun="' + Number(skey.slice(7)) + '">重跑</button>' : "") +
              '<span class="sub">' + subBadges + "</span></div>" +
              '<div class="wb-sess-head-r">' + (isMain ? '<button type="button" class="btn btn-xs btn-primary" data-wb-act="open-llm">LLM 配置</button>' : '<button type="button" class="btn btn-xs" data-wb-act="open-steer">规划纠偏</button>') + "</div></div>" +
            (isMain ? '<div id="wb-sess-chat" class="wb-sess-chat"></div>' : '<div class="wb-virt-feed" id="wb-virt-feed">' + virtualFeedHtml(skey) + "</div>") +
            composerHtml +
          "</section>" +
        "</div>";

      const side = document.getElementById("wb-sess-side");
      const sqInput = document.getElementById("wb-sess-q");
      if (sqInput) {
        let timer = null;
        sqInput.oninput = () => {
          ui.sessQ = sqInput.value;
          clearTimeout(timer);
          timer = setTimeout(() => {
            const pos = sqInput.selectionStart;
            side.innerHTML = renderSessionTreeHtml();
            const ni = document.getElementById("wb-sess-q");
            if (ni) { ni.focus(); try { ni.setSelectionRange(pos, pos); } catch {} }
          }, 180);
        };
      }
      side.onclick = (ev) => {
        const b = ev.target.closest("[data-skey]");
        if (!b) return;
        ui.sessionKey = b.dataset.skey;
        if (ui.sessionKey.startsWith("conv:")) ui.convId = Number(ui.sessionKey.slice(4));
        renderWbChat(box);
      };

      if (isMain) {
        const holder = document.getElementById("wb-sess-chat");
        if (holder && typeof mountChatPanel === "function") {
          const h = mountChatPanel(holder, tid, { compact: true, convId: ui.convId });
          chatHandle = h;
        } else if (holder) {
          holder.innerHTML = '<div class="empty">对话组件不可用，请前往「打开完整对话」。</div>';
        }
      } else {
        const feed = document.getElementById("wb-virt-feed");
        if (feed) feed.scrollTop = feed.scrollHeight;
        const sendVirt = async () => {
          const inp = document.getElementById("wb-vc-input");
          const content = (inp && inp.value || "").trim();
          if (!content) return toast("请输入指令内容", "err");
          try {
            if (skey.startsWith("intent:")) {
              const iid = Number(skey.slice(7));
              await api("/business/task/" + tid + "/intents/" + iid + "/messages", { method: "POST", body: { content } });
              toast("指令已发送给意图 #" + iid);
            } else {
              const mode = (document.getElementById("wb-vc-mode") || {}).value || "steer";
              const r = await api("/business/task/" + tid + "/" + (mode === "broadcast" ? "broadcast" : "steer"), { method: "POST", body: { content } });
              toast(r.msg || "已发送");
            }
            inp.value = "";
            await load({ keepScroll: true });
            renderVirtualSessionFeedOnly(true);
          } catch (e) { toast(e.message, "err"); }
        };
        const sb = document.getElementById("wb-vc-send");
        if (sb) sb.onclick = sendVirt;
        const vi = document.getElementById("wb-vc-input");
        if (vi) vi.onkeydown = (ev) => {
          if (ev.key === "Enter" && !ev.shiftKey && !ev.isComposing) { ev.preventDefault(); sendVirt(); }
        };
      }

      box.onclick = async (ev) => {
        const proxy = ev.target.closest("[data-wb-proxy]");
        if (proxy) {
          const t = document.getElementById(proxy.dataset.wbProxy);
          if (t) t.click();
          return;
        }
        const det = ev.target.closest("[data-intent-detail]");
        if (det) { openIntentDetailModal(Number(det.dataset.intentDetail)); return; }
        const rr = ev.target.closest("[data-intent-rerun]");
        if (rr) {
          await act(() => api("/business/task/" + tid + "/intents/" + rr.dataset.intentRerun + "/control", { method: "POST", body: { action: "rerun" } }), "已重置为待执行");
          return;
        }
        const actBtn = ev.target.closest("[data-wb-act]");
        if (!actBtn) return;
        const a = actBtn.dataset.wbAct;
        if (a === "open-llm") openLlmModal();
        else if (a === "open-steer") openSteerModal("steer");
        else if (a === "side-q") openSideQuestionModal();
        else if (a === "new-conv") {
          try {
            const r = await api("/business/conversation", { method: "POST", body: { taskId: tid, title: "新会话 " + new Date().toLocaleString() } });
            const cid = r.data && r.data.conversationId;
            const cr = await api("/business/conversations?taskId=" + tid + "&limit=50").catch(() => ({ data: [] }));
            convs = cr.data || convs;
            if (cid) { ui.convId = cid; ui.sessionKey = "conv:" + cid; }
            toast("已创建新会话");
            renderWbChat(box);
          } catch (e) { toast(e.message, "err"); }
        }
      };
    };

    // ---------------- 播报板（对标 Console Broadcast 时间线） ----------------
    const broadcastItems = () => {
      const out = [];
      const kindMap = { goal: "目标", intent: "意图", fact: "事实", finding: "漏洞", hint: "提示", system: "系统" };
      for (const a of allActs) {
        const cat = activityCategory(a);
        out.push({ id: "a" + a.seq, cat, kindLabel: kindMap[cat], ref: "#" + (a.seq || a.activityId), state: "", actor: a.actor || "", text: a.message || "", extra: a.payload && typeof a.payload === "string" && a.payload.length > 2 ? a.payload : "", ts: a.createTime, raw: a });
      }
      for (const h of wb.hints || []) {
        out.push({ id: "h" + h.hintId, cat: "hint", kindLabel: "提示", ref: "#" + h.hintId, state: h.consumed ? "已采纳" : "待采纳", actor: h.actor || "human", text: h.content || "", extra: "", ts: h.createTime, raw: h });
      }
      for (const f of wb.findings || []) {
        out.push({ id: "f" + f.findingId, cat: "finding", kindLabel: "漏洞", ref: "#" + f.findingId, state: f.evidenceLevel || f.status || "", actor: f.createBy || "agent", text: (f.title || "") + (f.summary ? " — " + f.summary : ""), extra: f.detail || "", ts: f.createTime, findingId: f.findingId });
      }
      const q = ui.bcQ.trim().toLowerCase();
      const filtered = out.filter((x) => {
        if (ui.bcKind !== "all" && x.cat !== ui.bcKind) return false;
        if (!q) return true;
        return (x.text + " " + x.actor + " " + x.ref + " " + x.kindLabel).toLowerCase().includes(q);
      });
      filtered.sort((a, b) => {
        const c = String(a.ts || "").localeCompare(String(b.ts || ""));
        return ui.bcDesc ? -c : c;
      });
      return filtered;
    };

    const broadcastItemsHtml = () => {
      const all = broadcastItems();
      const rows = all.slice(0, ui.bcLimit);
      if (!rows.length) return '<div class="empty" style="padding:36px">暂无匹配的播报事件</div>';
      let lastDay = "";
      let html = "";
      for (const r of rows) {
        const day = String(r.ts || "").slice(0, 10);
        if (day !== lastDay) {
          lastDay = day;
          html += '<div class="wb-bc-day">' + esc(day) + "</div>";
        }
        html += '<div class="wb-bc-item" data-bc-id="' + r.id + '">' +
          '<div class="wb-bc-time"><div class="mono">' + esc(String(r.ts || "").slice(11, 19) || "-") + '</div><div class="sub">' + esc(relTimeStr(r.ts)) + "</div></div>" +
          '<div class="wb-bc-node ' + r.cat + '">' + (r.cat === "finding" ? "!" : r.cat === "hint" ? "?" : r.cat === "intent" ? "→" : "•") + "</div>" +
          '<div class="wb-bc-body"><div class="wb-bc-meta">' +
            '<span class="wb-bc-cat">' + r.kindLabel + "</span><code>" + esc(r.ref) + "</code>" +
            (r.state ? badge(r.state, r.state === "待采纳" ? "tier" : "badge") : "") +
            '<span class="wb-bc-actor">' + esc(r.actor) + "</span></div>" +
            '<div class="wb-bc-text">' + esc(r.text) + "</div>" +
            (r.extra ? '<pre class="code wb-bc-extra" style="display:none">' + esc(r.extra) + "</pre>" : "") +
          "</div></div>";
      }
      if (all.length > ui.bcLimit) {
        html += '<div class="wb-bc-more"><button type="button" class="btn btn-sm" data-wb-act="bc-more">加载更多（已显示 ' + ui.bcLimit + " / " + all.length + "）</button></div>";
      }
      return html;
    };

    const renderWbBroadcast = (box) => {
      const chips = [["all", "全部"], ["goal", "目标"], ["intent", "意图"], ["fact", "事实"], ["finding", "漏洞"], ["hint", "提示"], ["system", "系统"]];
      box.innerHTML =
        '<div class="card wb-bc-card">' +
          '<div class="wb-bc-toolbar">' +
            '<input id="wb-bc-q" class="wb-bc-q" value="' + esc(ui.bcQ) + '" placeholder="搜索内容 / 来源 / 节点 id"/>' +
            '<div class="wb-bc-chips">' + chips.map(([k, l]) => '<button type="button" class="btn btn-xs' + (ui.bcKind === k ? " btn-primary" : "") + '" data-bc-kind="' + k + '">' + l + "</button>").join("") + "</div>" +
            '<div class="wb-bc-tools">' +
              '<span class="wb-live-pill" id="wb-bc-live-pill" style="display:none;cursor:pointer"></span>' +
              '<button type="button" class="btn btn-sm" id="wb-bc-order">↓ ' + (ui.bcDesc ? "最新在前" : "最早在前") + "</button>" +
              '<button type="button" class="btn btn-sm' + (ui.bcAuto ? " is-on" : "") + '" id="wb-bc-auto">自动刷新 ' + (ui.bcAuto ? "开" : "关") + "</button>" +
              '<button type="button" class="btn btn-sm btn-primary" data-wb-act="bc-send">＋ 全员广播</button>' +
            "</div>" +
          "</div>" +
          '<div class="wb-bc-list" id="wb-bc-list">' + broadcastItemsHtml() + "</div>" +
        "</div>";
      const qEl = document.getElementById("wb-bc-q");
      let timer = null;
      qEl.oninput = () => {
        ui.bcQ = qEl.value;
        clearTimeout(timer);
        timer = setTimeout(() => {
          document.getElementById("wb-bc-list").innerHTML = broadcastItemsHtml();
        }, 180);
      };
      box.onclick = (ev) => {
        const ck = ev.target.closest("[data-bc-kind]");
        if (ck) {
          ui.bcKind = ck.dataset.bcKind;
          ui.bcLimit = 60;
          renderWbBroadcast(box);
          return;
        }
        const item = ev.target.closest(".wb-bc-item");
        if (item && !ev.target.closest("button")) {
          const x = broadcastItems().find((i) => i.id === item.dataset.bcId);
          if (x && x.findingId) { openFindingDetail(x.findingId); return; }
          if (x && x.extra) {
            const pre = item.querySelector(".wb-bc-extra");
            if (pre) pre.style.display = pre.style.display === "none" ? "block" : "none";
          }
          return;
        }
        if (ev.target.closest("#wb-bc-order")) { ui.bcDesc = !ui.bcDesc; renderWbBroadcast(box); return; }
        if (ev.target.closest("#wb-bc-auto")) { ui.bcAuto = !ui.bcAuto; renderWbBroadcast(box); return; }
        const a = ev.target.closest("[data-wb-act]");
        if (a && a.dataset.wbAct === "bc-more") { ui.bcLimit += 80; renderWbBroadcast(box); }
        else if (a && a.dataset.wbAct === "bc-send") openSteerModal("broadcast");
      };
      const pill = document.getElementById("wb-bc-live-pill");
      if (pill) pill.onclick = () => { document.getElementById("wb-bc-list").innerHTML = broadcastItemsHtml(); pill.style.display = "none"; };
    };

    // ---------------- 概览（Console Work Set + 目标/约束/凭据/出口/心跳） ----------------
    const goalListHtml = (d) => {
      const goals = d.goals || [];
      if (!goals.length) return '<div class="empty" style="padding:16px">暂无验收目标，点击右上角「＋ 新增」添加。</div>';
      return goals.map((g) =>
        '<div class="wb-ov-item"><div class="wb-ov-item-main">' +
          '<span class="wb-sess-ico ' + (g.goalMet ? "ok" : "open") + '">' + (g.goalMet ? "✓" : "○") + "</span>" +
          '<div class="wb-ov-item-body"><div class="wb-ov-item-title"><b>' + esc(g.title) + "</b>" + (g.goalMet ? badge("已达成", "st-completed") : badge(g.status || "未达成", "tier")) + "</div>" +
          '<div class="wb-clamp2 wb-ov-sub" title="' + esc(g.acceptance || "") + '">' + esc(g.acceptance || "—") + "</div></div>" +
        '</div><div class="ops"><button type="button" class="btn btn-xs" data-goal-edit="' + g.goalId + '">编辑</button><button type="button" class="btn btn-xs btn-danger" data-goal-del="' + g.goalId + '">删除</button></div></div>',
      ).join("");
    };

    const constraintListHtml = (d) => {
      const cons = d.constraints || [];
      if (!cons.length) return '<div class="empty" style="padding:16px">暂无操作约束。可添加 forbid / require / note 约束限制智能体行为。</div>';
      return cons.map((c) =>
        '<div class="wb-ov-item"><div class="wb-ov-item-main">' +
          badge(c.kind, c.kind === "forbid" ? "st-failed" : "tier") +
          '<div class="wb-ov-item-body"><div class="wb-clamp2" title="' + esc(c.content) + '">' + esc(c.content) + "</div></div></div>" +
          '<div class="ops"><button type="button" class="btn btn-xs' + (c.enabled ? " is-on" : "") + '" data-con-toggle="' + c.constraintId + '" title="点击' + (c.enabled ? "停用" : "启用") + '">' + (c.enabled ? "启用中" : "已停用") + '</button><button type="button" class="btn btn-xs" data-con-edit="' + c.constraintId + '">编辑</button><button type="button" class="btn btn-xs btn-danger" data-con-del="' + c.constraintId + '">删除</button></div></div>',
      ).join("");
    };

    const renderWbOverview = (box) => {
      const d = wb;
      const counts = (d.engine && d.engine.intentCounts) || {};
      const intents = d.intents || [];
      const buckets = { running: 0, open: 0, done: 0, blocked: 0 };
      intents.forEach((i) => { const b = intentBucket(i.state); if (buckets[b] !== undefined) buckets[b]++; });
      const activeIntents = filterWbIntents(intents, { state: "running", sort: "id_desc" }).concat(filterWbIntents(intents, { state: "open", sort: "id_asc" }));
      const runningShown = activeIntents.slice(0, 6);
      const blockedIntents = filterWbIntents(intents, { state: "blocked", sort: "id_desc" });
      const goals = d.goals || [];
      const met = goals.filter((g) => g.goalMet).length;
      const cov = d.coverage || {};
      const e = d.engine || {};
      const goalPct = goals.length ? Math.round((met / goals.length) * 100) : 0;
      const er = d.egressReceipt || null;
      const erRec = er && er.receipt && typeof er.receipt === "object" ? er.receipt : {};
      const pp = d.programProfile || null;

      const miniIntentRow = (i, showRerun) =>
        '<div class="wb-mini-row" data-intent-detail="' + i.intentId + '" title="' + esc(i.summary) + '">' +
          intBadge(i.state) + '<code class="mono">#' + i.intentId + '</code><span class="wb-ell">' + esc(i.summary || "") + "</span>" +
          (showRerun ? '<button type="button" class="btn btn-xs" data-intent-rerun="' + i.intentId + '">重跑</button>' : '<span class="sub mono">' + fmtCompactNum(i.tokens || 0) + "</span>") +
        "</div>";

      box.innerHTML =
        '<div class="wb-kpi-grid">' +
          '<div class="card wb-kpi"><div class="wb-kpi-lbl">意图进度</div><div class="wb-kpi-val">' + (counts.done ?? buckets.done) + " <small>/ " + intents.length + '</small></div><div class="wb-kpi-sub">待领 ' + (counts.open ?? buckets.open) + " · 执行中 " + buckets.running + " · 受阻 " + (counts.blocked ?? buckets.blocked) + "</div></div>" +
          '<div class="card wb-kpi"><div class="wb-kpi-lbl">验收目标</div><div class="wb-kpi-val">' + met + " <small>/ " + goals.length + '</small></div><div class="wb-kpi-sub">' + (met === goals.length && goals.length ? "全部达成" : "未达成不允许收官") + "</div></div>" +
          '<div class="card wb-kpi"><div class="wb-kpi-lbl">资产 / 漏洞</div><div class="wb-kpi-val">' + (d.assets || []).length + " <small>/ " + (d.findings || []).length + '</small></div><div class="wb-kpi-sub">覆盖 ' + (cov.coveredAssets ?? 0) + " / " + (cov.assetTotal ?? 0) + "</div></div>" +
          '<div class="card wb-kpi"><div class="wb-kpi-lbl">流量 / 证据</div><div class="wb-kpi-val">' + (d.trafficCount ?? 0) + " <small>/ " + (d.evidences || []).length + '</small></div><div class="wb-kpi-sub">报告 ' + (d.reports || []).length + " · 附件 " + (d.artifacts || []).length + "</div></div>" +
        "</div>" +

        '<div class="wb-workset-grid">' +
          '<div class="card"><div class="card-head"><b>进行中 / 待领意图</b><button type="button" class="btn btn-xs" data-wb-act="goto-intents">查看全部 ' + (buckets.running + buckets.open) + "</button></div><div class=\"card-body\">" +
            (runningShown.map((i) => miniIntentRow(i, false)).join("") || '<div class="empty" style="padding:16px">暂无进行中或待领意图</div>') +
          "</div></div>" +
          '<div class="card"><div class="card-head"><b>需要关注</b><span class="hint">实时汇总</span></div><div class="card-body"><div class="wb-attn-grid">' +
            '<div data-wb-act="goto-findings" class="wb-attn-cell"><div class="wb-attn-num bad">' + (d.findings || []).length + '</div><div class="wb-attn-lbl">发现漏洞</div></div>' +
            '<div data-wb-act="goto-intents" class="wb-attn-cell"><div class="wb-attn-num info">' + buckets.running + '</div><div class="wb-attn-lbl">执行中</div></div>' +
            '<div data-wb-act="goto-intents" class="wb-attn-cell"><div class="wb-attn-num">' + buckets.open + '</div><div class="wb-attn-lbl">待领 frontier</div></div>' +
            '<div data-wb-act="goto-blocked" class="wb-attn-cell"><div class="wb-attn-num bad">' + buckets.blocked + '</div><div class="wb-attn-lbl">受阻/耗尽</div></div>' +
            ((d.pendingApprovals || []).length ? '<div data-wb-act="goto-intercept" class="wb-attn-cell wide"><div class="wb-attn-num warn">' + d.pendingApprovals.length + '</div><div class="wb-attn-lbl">待审批拦截 · 点击处理 →</div></div>' : "") +
          "</div></div></div>" +
          '<div class="card"><div class="card-head"><b>最近发现</b><button type="button" class="btn btn-xs" data-wb-act="goto-findings">全部</button></div><div class="card-body">' +
            ((d.findings || []).slice(0, 6).map((f) => '<div class="wb-mini-row" data-fdetail="' + f.findingId + '">' + sevBadge(f.severity) + '<span class="wb-ell">' + esc(f.title) + "</span></div>").join("") || '<div class="empty" style="padding:16px">暂无漏洞发现</div>') +
          "</div></div>" +
        "</div>" +

        (blockedIntents.length
          ? '<div class="card wb-blocked-card"><div class="card-head"><b>⚠ 被拦 / 出错 / 耗尽意图 <span class="sub">（共 ' + blockedIntents.length + " 条）</span></b>" +
            '<button type="button" class="btn btn-xs btn-primary" data-wb-act="rerun-blocked">全部重跑</button></div><div class="card-body">' +
            blockedIntents.slice(0, 12).map((i) => miniIntentRow(i, true)).join("") +
            (blockedIntents.length > 12 ? '<div class="sub" style="margin-top:8px;font-size:12px">其余 ' + (blockedIntents.length - 12) + ' 条可在「探索意图」中筛选查看。</div>' : "") +
            "</div></div>"
          : "") +

        '<div class="split">' +
          '<div class="card"><div class="card-head"><b>目标管理</b><button type="button" class="btn btn-xs btn-primary" id="wb-goal-add">＋ 新增目标</button></div><div class="card-body wb-ov-list">' + goalListHtml(d) + "</div></div>" +
          '<div class="card"><div class="card-head"><b>操作约束</b><button type="button" class="btn btn-xs btn-primary" id="wb-con-add">＋ 新增约束</button></div><div class="card-body wb-ov-list">' + constraintListHtml(d) + "</div></div>" +
        "</div>" +

        '<div class="split">' +
          '<div class="card"><div class="card-head"><b>目标登录凭据</b><button type="button" class="btn btn-xs btn-primary" data-wb-act="cred-add">＋ 添加角色</button></div><div class="card-body">' +
            ((d.credentials || []).length
              ? dataTable(["角色/名称", "账号", "状态", "操作"], d.credentials, (c) =>
                  "<tr><td><b>" + esc(c.name) + '</b><div class="sub">' + esc(c.role || "") + '</div></td><td class="mono">' + esc(c.username || "-") + "</td><td>" + badge(c.status || "-", c.status === "ok" || c.status === "valid" ? "st-completed" : "tier") + '</td><td class="ops"><button class="btn btn-xs" data-cred-edit="' + c.credentialId + '">编辑</button><button class="btn btn-xs" data-cred-check="' + c.credentialId + '">验证</button><button class="btn btn-xs btn-danger" data-cred-del="' + c.credentialId + '">删除</button></td></tr>',
                )
              : '<div class="empty" style="padding:10px 0">未配置登录凭据。可添加 admin / user_a / user_b 等多角色，供越权对照测试使用。</div>') +
          "</div></div>" +
          '<div class="card"><div class="card-head"><b>心跳与出口回执</b><span class="badge tier">只读快照</span></div><div class="card-body"><div class="wb-hb-grid">' +
            "<div><span>引擎态</span><b>" + esc(e.paused ? "已暂停" : (e.phase || (e.running ? "running" : "idle"))) + "</b></div>" +
            "<div><span>运行 Worker</span><b class='mono'>" + buckets.running + "</b></div>" +
            "<div><span>最近活动</span><b class='mono'>" + esc(String(((allActs[0] || {}).createTime) || "—").slice(11, 19)) + "</b></div>" +
            "<div><span>目标达成</span><b class='mono'>" + met + "/" + goals.length + "</b><div class='wb-progress'><i style='width:" + goalPct + "%'></i></div></div>" +
          "</div>" +
          (er
            ? '<div class="wb-egress-box"><div class="wb-egress-grid"><div><span>出口类型</span><b>' + esc(er.proxyPool || er.role || erRec.egressType || "记录代理") + '</b></div><div><span>默认 UA</span><b class="mono">' + esc(String(er.ua || erRec.ua || "-").slice(0, 40)) + "</b></div><div><span>流量捕获</span><b>" + (er.capture ? "开启" : "关闭") + "</b></div><div><span>快照时间</span><b class='mono'>" + esc(String(er.createTime || "").slice(0, 19)) + "</b></div></div><details class='wb-detail-fold'><summary>查看出口回执明细</summary><pre class='code'>" + esc(JSON.stringify(er.receipt || er, null, 2)) + "</pre></details></div>"
            : '<div class="sub wb-muted-line">出口快照将在任务首次构建 Agent 时冻结生成。</div>') +
          "</div></div>" +
        "</div>" +

        '<div class="split">' +
          '<div class="card"><div class="card-head"><b>最新活动</b><button type="button" class="btn btn-xs" data-wb-act="goto-broadcast">进入播报板</button></div><div class="card-body"><div class="wb-act-list">' +
            (allActs.slice(0, 15).map((a) => '<div class="wb-act-line"><span class="mono sub">' + esc(String(a.createTime || "").slice(11, 19)) + "</span>" + badge(KIND_LABELS[activityCategory(a)] || a.kind, "tier") + "<span class='wb-ell' title='" + esc(a.message) + "'>" + esc(a.message) + "</span></div>").join("") || '<div class="empty">暂无活动</div>') +
          "</div></div></div>" +
          '<div class="card"><div class="card-head"><b>任务配置摘要</b><button type="button" class="btn btn-xs" id="wb-ov-go-settings">配置 Program Profile</button></div><div class="card-body"><div class="kv">' +
            "<div><span>来源任务（只读继承）</span><b>" + ((d.sourceTasks || []).length ? d.sourceTasks.map((s) => '<button type="button" class="btn btn-xs" data-wbsrc="' + s.taskId + '">#' + s.taskId + " " + esc(s.taskName || "") + "</button>").join(" ") : "无") + "</b></div>" +
            "<div><span>Program Profile</span><b class='wb-wrap-any'>" + (pp ? esc(JSON.stringify({ allowed: pp.allowedHosts, denied: pp.deniedHosts, rps: pp.rps, dryRun: pp.dryRun })) : "未配置（不影响现有流程）") + "</b></div>" +
            "<div><span>最新 Harness</span><b class='wb-wrap-any'>" + (d.latestRun ? esc(JSON.stringify(d.latestRun)) : "暂无") + "</b></div>" +
          "</div></div></div>" +
        "</div>";

      document.getElementById("wb-goal-add").onclick = () => openGoalModal(null);
      document.getElementById("wb-con-add").onclick = () => openConstraintModal(null);
      const setBtn = document.getElementById("wb-ov-go-settings");
      if (setBtn) setBtn.onclick = () => switchTab("settings");

      box.onclick = async (ev) => {
        const det = ev.target.closest("[data-intent-detail]");
        const rr = ev.target.closest("[data-intent-rerun]");
        const fd = ev.target.closest("[data-fdetail]");
        if (rr) {
          ev.stopPropagation();
          await act(() => api("/business/task/" + tid + "/intents/" + rr.dataset.intentRerun + "/control", { method: "POST", body: { action: "rerun" } }), "已重置为待执行");
          return;
        }
        if (fd) { openFindingDetail(fd.dataset.fdetail); return; }
        if (det) { openIntentDetailModal(Number(det.dataset.intentDetail)); return; }
        const aBtn = ev.target.closest("[data-wb-act]");
        if (aBtn) {
          const a = aBtn.dataset.wbAct;
          if (a === "goto-intents") { ui.intentState = ""; switchTab("intents"); }
          else if (a === "goto-blocked") { ui.intentState = "blocked"; ui.intentPage = 1; switchTab("intents"); }
          else if (a === "goto-findings") switchTab("findings");
          else if (a === "goto-intercept") switchTab("intercept");
          else if (a === "goto-broadcast") switchTab("broadcast");
          else if (a === "rerun-blocked") await act(() => api("/business/task/" + tid + "/intents/rerun-blocked", { method: "POST" }), "已重跑受阻意图");
          else if (a === "cred-add") openCredModal(null);
          return;
        }
        try {
          if (ev.target.closest("[data-wbsrc]")) { openWorkbench(Number(ev.target.closest("[data-wbsrc]").dataset.wbsrc)); return; }
          const ge = ev.target.closest("[data-goal-edit]");
          if (ge) { openGoalModal(goals.find((x) => String(x.goalId) === ge.dataset.goalEdit)); return; }
          const gd = ev.target.closest("[data-goal-del]");
          if (gd) {
            if (!confirm("删除该验收目标？")) return;
            await api("/business/task/" + tid + "/goals/" + gd.dataset.goalDel, { method: "DELETE" });
            toast("已删除"); await load({ keepScroll: true }); return;
          }
          const ce = ev.target.closest("[data-con-edit]");
          if (ce) { openConstraintModal((d.constraints || []).find((x) => String(x.constraintId) === ce.dataset.conEdit)); return; }
          const ct = ev.target.closest("[data-con-toggle]");
          if (ct) {
            const c = (d.constraints || []).find((x) => String(x.constraintId) === ct.dataset.conToggle);
            if (c) await api("/business/task/" + tid + "/constraints/" + c.constraintId, { method: "PUT", body: { kind: c.kind, content: c.content, enabled: !c.enabled } });
            toast(c && c.enabled ? "约束已停用" : "约束已启用"); await load({ keepScroll: true }); return;
          }
          const cd = ev.target.closest("[data-con-del]");
          if (cd) {
            if (!confirm("删除该约束？")) return;
            await api("/business/task/" + tid + "/constraints/" + cd.dataset.conDel, { method: "DELETE" });
            toast("已删除"); await load({ keepScroll: true }); return;
          }
          const cre = ev.target.closest("[data-cred-edit]");
          if (cre) { openCredModal((d.credentials || []).find((x) => String(x.credentialId) === cre.dataset.credEdit)); return; }
          const crc = ev.target.closest("[data-cred-check]");
          if (crc) {
            toast("正在验证凭据…");
            const r = await api("/business/credential/" + crc.dataset.credCheck + "/check", { method: "POST" });
            toast(r.msg || "验证完成"); await load({ keepScroll: true }); return;
          }
          const crd = ev.target.closest("[data-cred-del]");
          if (crd) {
            if (!confirm("确认删除该角色凭据？")) return;
            await api("/business/credential/" + crd.dataset.credDel, { method: "DELETE" });
            toast("已删除凭据"); await load({ keepScroll: true }); return;
          }
        } catch (e) { toast(e.message, "err"); }
      };
    };

    const openGoalModal = (g) => {
      openModal(g ? "编辑验收目标" : "新增验收目标",
        '<div class="form-stack"><div class="wb-field"><label>目标标题</label><input id="g-title" value="' + esc(g ? g.title : "") + '" placeholder="例如：拿到目标机 root 权限"/></div>' +
        '<div class="wb-field"><label>验收标准</label><textarea id="g-acc" rows="3" placeholder="支持 L3/高危/资产/漏洞>=1/包含:xxx，分号表示 AND">' + esc(g ? g.acceptance || "" : "") + '</textarea></div><button class="btn btn-primary" id="g-save">保存</button></div>');
      document.getElementById("g-save").onclick = async () => {
        try {
          const body = { title: document.getElementById("g-title").value.trim(), acceptance: document.getElementById("g-acc").value.trim() };
          if (!body.title) return toast("目标标题不能为空", "err");
          if (g) await api("/business/task/" + tid + "/goals/" + g.goalId, { method: "PUT", body });
          else await api("/business/task/" + tid + "/goals", { method: "POST", body });
          closeModal();
          toast("已保存目标");
          await load({ keepScroll: true });
        } catch (e) { toast(e.message, "err"); }
      };
    };

    const openConstraintModal = (c) => {
      openModal(c ? "编辑操作约束" : "新增操作约束",
        '<div class="form-stack"><div class="wb-field"><label>约束类型</label><select id="c-kind">' +
          [["forbid", "forbid 禁止"], ["require", "require 必须"], ["note", "note 说明"]].map(([k, l]) => '<option value="' + k + '"' + (((c && c.kind) || "forbid") === k ? " selected" : "") + ">" + l + "</option>").join("") +
          '</select></div><div class="wb-field"><label>约束内容</label><textarea id="c-content" rows="3" placeholder="例如：禁止对生产数据库执行写操作">' + esc(c ? c.content : "") + '</textarea></div><button class="btn btn-primary" id="c-save">保存</button></div>');
      document.getElementById("c-save").onclick = async () => {
        try {
          const body = { kind: document.getElementById("c-kind").value, content: document.getElementById("c-content").value.trim(), enabled: c ? c.enabled !== false : true };
          if (!body.content) return toast("约束内容不能为空", "err");
          if (c) await api("/business/task/" + tid + "/constraints/" + c.constraintId, { method: "PUT", body });
          else await api("/business/task/" + tid + "/constraints", { method: "POST", body: { kind: body.kind, content: body.content } });
          closeModal();
          toast("约束已保存");
          await load({ keepScroll: true });
        } catch (e) { toast(e.message, "err"); }
      };
    };

    const openCredModal = (c) => {
      openModal(c ? "编辑目标凭据" : "添加目标登录凭据",
        '<div class="form-stack">' +
          '<div class="wb-field"><label>角色名称</label><input id="cr-name" value="' + esc(c ? c.name : "") + '" placeholder="例如 admin / user_a"/></div>' +
          '<div class="form-row"><input id="cr-role" placeholder="角色标识（如 admin）" value="' + esc(c ? c.role || "" : "") + '"/><input id="cr-user" placeholder="用户名" value="' + esc(c ? c.username || "" : "") + '"/></div>' +
          '<div class="form-row"><input type="password" id="cr-secret" placeholder="密码/Secret' + (c ? "（留空则不修改）" : "") + '"/><input id="cr-url" placeholder="登录地址 URL" value="' + esc(c ? c.loginUrl || "" : "") + '"/></div>' +
          '<input id="cr-remark" placeholder="备注（可选）" value="' + esc(c ? c.remark || "" : "") + '"/>' +
          '<button class="btn btn-primary" id="cr-save">保存</button></div>');
      document.getElementById("cr-save").onclick = async () => {
        try {
          const body = {
            taskId: tid,
            name: document.getElementById("cr-name").value.trim(),
            role: document.getElementById("cr-role").value.trim(),
            username: document.getElementById("cr-user").value.trim(),
            secret: document.getElementById("cr-secret").value,
            loginUrl: document.getElementById("cr-url").value.trim(),
            remark: document.getElementById("cr-remark").value.trim(),
          };
          if (!body.name) return toast("角色名称不能为空", "err");
          if (c) await api("/business/credential", { method: "PUT", body: { ...body, credentialId: c.credentialId } });
          else await api("/business/credential", { method: "POST", body });
          closeModal();
          toast("凭据已保存");
          await load({ keepScroll: true });
        } catch (e) { toast(e.message, "err"); }
      };
    };

    // ---------------- 探索意图（可筛选、分页、紧凑不折行） ----------------
    const renderWbIntents = (box) => {
      const filtered = filterWbIntents(wb.intents || [], { q: ui.intentQ, state: ui.intentState, sort: ui.intentSort });
      const total = filtered.length;
      const pages = Math.max(1, Math.ceil(total / ui.intentSize));
      if (ui.intentPage > pages) ui.intentPage = pages;
      const start = (ui.intentPage - 1) * ui.intentSize;
      const pageRows = filtered.slice(start, start + ui.intentSize);
      const tokenSum = (wb.intents || []).reduce((s, i) => s + (Number(i.tokens) || 0), 0);

      const headCols = [["62px", "ID"], ["auto", "摘要"], ["96px", "状态"], ["110px", "Worker"], ["84px", "Token"], ["180px", "停止原因"], ["186px", "操作"]];
      const colgroup = headCols.map(([w]) => '<col style="width:' + w + '"/>').join("");
      const thead = "<thead><tr>" + headCols.map(([, h]) => "<th>" + h + "</th>").join("") + "</tr></thead>";
      const tbody = pageRows.length
        ? pageRows.map((i) =>
            '<tr data-irid="' + i.intentId + '" class="wb-click-tr">' +
              '<td class="mono">#' + i.intentId + "</td>" +
              '<td><div class="wb-ell" title="' + esc(i.summary) + '">' + esc(i.summary) + "</div></td>" +
              "<td>" + intBadge(i.state) + "</td>" +
              '<td class="mono"><div class="wb-ell" title="' + esc(i.worker || "") + '">' + esc(i.worker || "-") + "</div></td>" +
              '<td class="mono" title="' + (i.tokens ?? 0) + '">' + fmtCompactNum(i.tokens || 0) + "</td>" +
              '<td><div class="wb-ell sub" title="' + esc(i.stopReason || "") + '">' + esc(i.stopReason || "—") + "</div></td>" +
              '<td class="ops"><button type="button" class="btn btn-xs" data-intent-msg="' + i.intentId + '">指令</button><button type="button" class="btn btn-xs" data-intent-rerun="' + i.intentId + '">重跑</button><button type="button" class="btn btn-xs btn-danger" data-intent-cancel="' + i.intentId + '">取消</button></td>' +
            "</tr>",
          ).join("")
        : '<tr><td colspan="7" class="empty">没有符合筛选条件的意图</td></tr>';

      box.innerHTML =
        '<div class="card"><div class="card-head wb-card-head-wrap"><div><b>探索意图（' + (wb.intents || []).length + '）</b><span class="sub wb-head-sum">Token 合计 ' + fmtCompactNum(tokenSum) + "</span></div>" +
          '<div class="ops"><button type="button" class="btn btn-xs" id="wb-rerun-blocked">重跑 blocked/stopped</button></div></div>' +
          '<div class="wb-filter-bar">' +
            '<input id="wb-i-q" value="' + esc(ui.intentQ) + '" placeholder="搜索摘要 / Worker / #ID / 停止原因"/>' +
            '<select id="wb-i-state">' +
              [["", "全部状态"], ["running", "执行中"], ["open", "待领取"], ["done", "已完成"], ["blocked", "受阻/耗尽/停止"], ["deleted", "已删除"]].map(([v, l]) => '<option value="' + v + '"' + (ui.intentState === v ? " selected" : "") + ">" + l + "</option>").join("") +
            "</select>" +
            '<select id="wb-i-sort">' +
              [["active_first", "活跃优先"], ["id_desc", "最新 ID 在前"], ["id_asc", "最早 ID 在前"], ["tokens_desc", "Token 从高到低"]].map(([v, l]) => '<option value="' + v + '"' + (ui.intentSort === v ? " selected" : "") + ">" + l + "</option>").join("") +
            "</select>" +
          "</div>" +
          '<div class="table-wrap"><table class="data wb-fixed-table">' + colgroup + thead + "<tbody>" + tbody + "</tbody></table></div>" +
          '<div class="wb-pager">' +
            '<span class="sub">共 ' + total + " 条 · 第 " + ui.intentPage + " / " + pages + " 页</span>" +
            '<div class="ops"><select id="wb-i-size">' + [12, 24, 50].map((n) => '<option value="' + n + '"' + (ui.intentSize === n ? " selected" : "") + ">" + n + " 条/页</option>").join("") + "</select>" +
            '<button type="button" class="btn btn-xs" id="wb-i-prev"' + (ui.intentPage <= 1 ? " disabled" : "") + ">上一页</button>" +
            '<button type="button" class="btn btn-xs" id="wb-i-next"' + (ui.intentPage >= pages ? " disabled" : "") + ">下一页</button></div>" +
          "</div></div>";

      const rq = document.getElementById("wb-i-q");
      let timer = null;
      rq.oninput = () => {
        ui.intentQ = rq.value;
        clearTimeout(timer);
        timer = setTimeout(() => {
          renderWbIntents(box);
          const ni = document.getElementById("wb-i-q");
          if (ni) { ni.focus(); try { ni.setSelectionRange(ni.value.length, ni.value.length); } catch {} }
        }, 200);
      };
      document.getElementById("wb-i-state").onchange = (e) => { ui.intentState = e.target.value; ui.intentPage = 1; renderWbIntents(box); };
      document.getElementById("wb-i-sort").onchange = (e) => { ui.intentSort = e.target.value; renderWbIntents(box); };
      document.getElementById("wb-i-size").onchange = (e) => { ui.intentSize = Number(e.target.value) || 12; ui.intentPage = 1; renderWbIntents(box); };
      document.getElementById("wb-i-prev").onclick = () => { ui.intentPage = Math.max(1, ui.intentPage - 1); renderWbIntents(box); };
      document.getElementById("wb-i-next").onclick = () => { ui.intentPage = Math.min(pages, ui.intentPage + 1); renderWbIntents(box); };
      document.getElementById("wb-rerun-blocked").onclick = () => act(() => api("/business/task/" + tid + "/intents/rerun-blocked", { method: "POST" }), "已重跑受阻意图");

      box.onclick = async (ev) => {
        const btn = ev.target.closest("button");
        if (btn) {
          const d = btn.dataset;
          try {
            if (d.intentMsg) { openIntentMessageModal(Number(d.intentMsg)); return; }
            if (d.intentRerun) { await api("/business/task/" + tid + "/intents/" + d.intentRerun + "/control", { method: "POST", body: { action: "rerun" } }); toast("已重置为待执行"); await load({ keepScroll: true }); return; }
            if (d.intentCancel) { await api("/business/task/" + tid + "/intents/" + d.intentCancel + "/control", { method: "POST", body: { action: "cancel" } }); toast("已取消意图"); await load({ keepScroll: true }); return; }
          } catch (e) { toast(e.message, "err"); return; }
        }
        const tr = ev.target.closest("tr[data-irid]");
        if (tr) openIntentDetailModal(Number(tr.dataset.irid));
      };
    };

    const openIntentMessageModal = (iid) => {
      openModal("向意图 #" + iid + " 发送指令",
        '<div class="form-stack"><p class="sub">指令将在该意图下一轮执行前注入 Worker，不会打断当前正在运行的命令。</p>' +
        '<textarea id="im-content" rows="4" placeholder="输入具体指令、补充上下文或纠偏方向…"></textarea><button class="btn btn-primary" id="im-send">发送指令</button></div>');
      noDirtyModal();
      const ta = document.getElementById("im-content");
      if (ta) ta.focus();
      document.getElementById("im-send").onclick = async () => {
        const content = (document.getElementById("im-content").value || "").trim();
        if (!content) return toast("指令不能为空", "err");
        try {
          const r = await api("/business/task/" + tid + "/intents/" + iid + "/messages", { method: "POST", body: { content } });
          closeModal();
          toast(r.msg || "指令已发送");
          await load({ keepScroll: true });
        } catch (e) { toast(e.message, "err"); }
      };
    };

    const openIntentDetailModal = (iid) => {
      const it = (wb.intents || []).find((x) => Number(x.intentId) === Number(iid));
      if (!it) return toast("意图不存在或已刷新", "err");
      const hints = (wb.hints || []).filter((h) => intentHintMatches(h, iid) || String(h.content || "").includes("intent #" + iid)).slice(0, 10);
      const hintsCardHtml = hints.length
        ? '<div class="card"><div class="card-head"><b>相关注入指令（' + hints.length + '）</b></div><div class="card-body"><div class="wb-act-list">'
          + hints.map((h) => '<div class="wb-hint-card">' + esc(h.content) + '<div class="sub mono">' + esc(h.actor || "") + " · " + esc(fmtTime(h.createTime)) + "</div></div>").join("")
          + "</div></div></div>"
        : "";
      openModal("探索意图 #" + it.intentId,
        '<div class="wb-modal-kv meta-row">' + intBadge(it.state) + badge("Worker " + (it.worker || "-"), "tier") + badge("Token " + fmtCompactNum(it.tokens || 0), "tier") + (it.createTime ? badge("创建 " + String(it.createTime).slice(5, 16), "badge") : "") + "</div>" +
        '<div class="card wb-detail-block"><div class="card-head"><b>意图摘要</b></div><div class="card-body wb-pre-wrap">' + esc(it.summary || "") + "</div></div>" +
        (it.stopReason ? '<div class="card wb-detail-block"><div class="card-head"><b>停止原因</b></div><div class="card-body wb-pre-wrap">' + esc(it.stopReason) + "</div></div>" : "") +
        '<div class="kv wb-detail-meta"><div><span>资产 ID</span><b>' + esc(JSON.stringify(it.assetIds || [])) + '</b></div><div><span>更新时间</span><b>' + esc(it.updateTime || "-") + '</b></div></div>' +
        '<div class="wb-field" style="margin-top:12px"><label>快捷发送指令</label><div class="form-row"><input id="idm-input" placeholder="向该 Worker 注入下一轮指令…"/><button class="btn btn-primary btn-sm" id="idm-send">发送</button></div></div>' +
        '<div class="ops" style="margin:12px 0"><button class="btn btn-sm btn-primary" id="idm-rerun">重跑意图</button><button class="btn btn-sm btn-danger" id="idm-cancel">取消意图</button><button class="btn btn-sm" id="idm-session">在 Worker 会话中查看</button></div>' +
        hintsCardHtml);

      noDirtyModal();
      document.getElementById("idm-send").onclick = async () => {
        const v = (document.getElementById("idm-input").value || "").trim();
        if (!v) return toast("请输入指令", "err");
        try {
          await api("/business/task/" + tid + "/intents/" + iid + "/messages", { method: "POST", body: { content: v } });
          closeModal();
          toast("指令已发送");
          await load({ keepScroll: true });
        } catch (e) { toast(e.message, "err"); }
      };
      document.getElementById("idm-rerun").onclick = async () => {
        closeModal();
        await act(() => api("/business/task/" + tid + "/intents/" + iid + "/control", { method: "POST", body: { action: "rerun" } }), "已重置为待执行");
      };
      document.getElementById("idm-cancel").onclick = async () => {
        closeModal();
        await act(() => api("/business/task/" + tid + "/intents/" + iid + "/control", { method: "POST", body: { action: "cancel" } }), "已取消");
      };
      document.getElementById("idm-session").onclick = () => {
        closeModal();
        ui.sessionKey = "intent:" + it.intentId;
        switchTab("chat");
      };
    };

    // ---------------- 探索链路（图谱可视化，补齐 Console graph tab） ----------------
    const GRAPH_KIND_META = {
      goal: { label: "目标", color: "#b47b1e" },
      asset: { label: "资产", color: "#2f7d57" },
      intent: { label: "意图", color: "#3f6d92" },
      fact: { label: "事实", color: "#7a6a9a" },
      finding: { label: "漏洞", color: "#b5463a" },
      digest: { label: "压缩", color: "#8a7a55" },
    };

    const renderWbGraph = (box) => {
      const g = wb.graph || { nodes: [], edges: [] };
      const allNodes = g.nodes || [];
      const kindsPresent = [...new Set(allNodes.map((n) => n.kind))];
      const q = ui.graphQ.trim().toLowerCase();
      const shownNodes = [];
      const columns = [
        ["goal", "asset"],
        ["intent"],
        ["fact", "digest"],
        ["finding"],
      ];
      const colOf = (k) => columns.findIndex((c) => c.includes(k));
      const perCol = { 0: 0, 1: 0, 2: 0, 3: 0 };
      const sorted = [...allNodes].sort((a, b) => {
        if (ui.graphSel && Number(a.nodeId) === Number(ui.graphSel)) return -1;
        if (ui.graphSel && Number(b.nodeId) === Number(ui.graphSel)) return 1;
        return (a.nodeId || 0) - (b.nodeId || 0);
      });
      for (const n of sorted) {
        if (!ui.graphKinds.includes(n.kind)) continue;
        if (q && !String(n.label || "").toLowerCase().includes(q) && !String(n.nodeKey || "").toLowerCase().includes(q)) continue;
        const c = colOf(n.kind);
        if (c < 0) continue;
        const cap = n.kind === "goal" || n.kind === "asset" ? 99 : ui.graphPerCol;
        const key = c * 10 + (n.kind === "digest" ? 1 : 0);
        // digest 与 fact 同列共享配额略放宽
        perCol[c] = perCol[c] || 0;
        if (perCol[c] >= (key === 21 ? ui.graphPerCol * 2 : cap)) continue;
        perCol[c]++;
        shownNodes.push(n);
      }
      const colX = [80, 360, 660, 960];
      const colCount = { 0: 0, 1: 0, 2: 0, 3: 0 };
      const pos = {};
      for (const n of shownNodes) {
        const c = colOf(n.kind);
        const idx = colCount[c]++;
        const rowY = 70 + idx * 66;
        pos[n.nodeId] = { x: colX[c], y: rowY };
      }
      const maxRows = Math.max(...Object.values(colCount), 1);
      const worldH = Math.max(460, maxRows * 66 + 110);
      const shownIds = new Set(shownNodes.map((n) => n.nodeId));
      const edges = (g.edges || []).filter((e) => shownIds.has(e.srcId) && shownIds.has(e.dstId));

      if (!ui.graphInited) {
        ui.graphK = Math.min(1.05, 1040 / 1180);
        ui.graphTx = 20;
        ui.graphTy = 30;
        ui.graphInited = true;
      }

      const nodeSvg = shownNodes.map((n) => {
        const p = pos[n.nodeId];
        const m = GRAPH_KIND_META[n.kind] || { color: "#888" };
        const sel = Number(n.nodeId) === Number(ui.graphSel);
        const label = String(n.label || n.nodeKey || "").slice(0, 22);
        const w = n.kind === "intent" || n.kind === "fact" ? 210 : 180;
        return '<g class="wb-g-node" data-gnode="' + n.nodeId + '" style="cursor:pointer">' +
          '<rect x="' + p.x + '" y="' + p.y + '" rx="7" width="' + w + '" height="40" fill="' + (sel ? "color-mix(in srgb, var(--primary) 16%, var(--panel))" : "var(--panel)") + '" stroke="' + (sel ? "var(--primary)" : m.color) + '" stroke-width="' + (sel ? 2.2 : 1.2) + '"/>' +
          '<circle cx="' + (p.x + 12) + '" cy="' + (p.y + 20) + '" r="4" fill="' + m.color + '"/>' +
          '<text x="' + (p.x + 22) + '" y="' + (p.y + 24) + '" font-size="11.5" fill="currentColor">' + esc(label) + "</text></g>";
      }).join("");

      const edgeSvg = edges.map((e) => {
        const a = pos[e.srcId], b = pos[e.dstId];
        if (!a || !b) return "";
        const hi = ui.graphSel && (e.srcId === ui.graphSel || e.dstId === ui.graphSel);
        return '<line x1="' + (a.x + 185) + '" y1="' + (a.y + 20) + '" x2="' + b.x + '" y2="' + (b.y + 20) + '" stroke="' + (hi ? "var(--primary)" : "var(--border)") + '" stroke-opacity="' + (hi ? "0.95" : "0.6") + '" stroke-width="' + (hi ? "1.8" : "1") + '"/>';
      }).join("");

      const selNode = allNodes.find((n) => Number(n.nodeId) === Number(ui.graphSel)) || null;
      let neighborIds = [];
      if (selNode) {
        for (const e of g.edges || []) {
          if (e.srcId === selNode.nodeId) neighborIds.push({ id: e.dstId, dir: "→", kind: e.kind });
          if (e.dstId === selNode.nodeId) neighborIds.push({ id: e.srcId, dir: "←", kind: e.kind });
        }
      }
      const nodeById = new Map(allNodes.map((n) => [Number(n.nodeId), n]));

      let detailHtml = '<div class="empty" style="padding:24px">点击左侧图谱中的任意节点，查看详情、关联链路并跳转到对应 Worker 会话。</div>';
      if (selNode) {
        let propsObj = selNode.props;
        try { if (typeof propsObj === "string") propsObj = JSON.parse(propsObj); } catch {}
        const m = GRAPH_KIND_META[selNode.kind] || { label: selNode.kind };
        const iid = propsObj && (propsObj.intentId || (String(selNode.nodeKey || "").startsWith("intent-") ? Number(String(selNode.nodeKey).slice(7)) : 0));
        const fid = propsObj && propsObj.findingId;
        detailHtml =
          '<div class="wb-g-detail-meta">' + badge(m.label, "tier") + '<code>' + esc(selNode.nodeKey || "") + "</code></div>" +
          '<div class="wb-g-detail-label">' + esc(selNode.label || "") + "</div>" +
          (iid ? '<div class="ops" style="margin:10px 0"><button class="btn btn-xs btn-primary" data-g-act="sess" data-iid="' + iid + '">打开 Worker 会话</button><button class="btn btn-xs" data-g-act="idetail" data-iid="' + iid + '">意图详情</button></div>' : "") +
          (fid ? '<div class="ops" style="margin:10px 0"><button class="btn btn-xs btn-primary" data-g-act="fdetail" data-fid="' + fid + '">查看漏洞详情</button></div>' : "") +
          '<details class="wb-detail-fold" open><summary>节点属性</summary><pre class="code">' + esc(JSON.stringify(propsObj || {}, null, 2)) + "</pre></details>" +
          '<div class="wb-g-neighbors"><b>关联节点（' + neighborIds.length + '）</b>' +
            neighborIds.slice(0, 30).map((nb) => {
              const nn = nodeById.get(Number(nb.id));
              return '<button type="button" class="wb-g-nb-btn" data-gnode-jump="' + nb.id + '"><span class="mono">' + nb.dir + "</span><span class='wb-ell'>" + esc(nn ? nn.label : "#" + nb.id) + "</span></button>";
            }).join("") + "</div>";
      }

      box.innerHTML =
        '<div class="card"><div class="card-head wb-card-head-wrap"><b>探索链路（' + allNodes.length + " 节点 · " + (g.edges || []).length + ' 边）</b>' +
          '<div class="ops"><button class="btn btn-xs" id="wb-g-fit">适应屏幕</button><button class="btn btn-xs" id="wb-g-zoom-in">＋</button><button class="btn btn-xs" id="wb-g-zoom-out">－</button></div></div>' +
          '<div class="wb-g-toolbar">' +
            Object.keys(GRAPH_KIND_META).filter((k) => kindsPresent.includes(k)).map((k) => '<button type="button" class="btn btn-xs' + (ui.graphKinds.includes(k) ? " is-on" : "") + '" data-g-kind="' + k + '"><span class="wb-g-dot" style="background:' + GRAPH_KIND_META[k].color + '"></span>' + GRAPH_KIND_META[k].label + "</button>").join("") +
            '<input id="wb-g-q" value="' + esc(ui.graphQ) + '" placeholder="搜索节点内容…"/>' +
            '<select id="wb-g-percol">' + [8, 16, 32, 60].map((n) => '<option value="' + n + '"' + (ui.graphPerCol === n ? " selected" : "") + ">每列最多 " + n + " 个</option>").join("") + "</select>" +
          "</div>" +
          '<div class="wb-g-layout">' +
            '<div class="wb-g-canvas-wrap"><div class="wb-g-cols-hint"><span>目标 / 资产</span><span>意图</span><span>事实 / 压缩</span><span>漏洞</span></div>' +
              '<svg id="wb-g-svg" viewBox="0 0 1180 560" class="wb-g-svg" style="height:560px"><g id="wb-g-view" transform="translate(' + ui.graphTx + "," + ui.graphTy + ") scale(" + ui.graphK + ')">' + edgeSvg + nodeSvg + "</g></svg>" +
              '<div class="wb-g-count sub">已绘制 ' + shownNodes.length + " / " + allNodes.length + ' 节点（滚轮缩放 · 拖拽平移）</div></div>' +
            '<aside class="wb-g-side" id="wb-g-side">' + detailHtml + "</aside>" +
          "</div></div>";

      const viewG = document.getElementById("wb-g-view");
      const applyT = () => viewG && viewG.setAttribute("transform", "translate(" + ui.graphTx + "," + ui.graphTy + ") scale(" + ui.graphK + ")");
      const fit = () => {
        if (!shownNodes.length) return;
        let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
        for (const p of Object.values(pos)) { minX = Math.min(minX, p.x); minY = Math.min(minY, p.y); maxX = Math.max(maxX, p.x + 210); maxY = Math.max(maxY, p.y + 40); }
        const k = Math.min(1140 / (maxX - minX || 1), 520 / (maxY - minY || 1), 1.4);
        ui.graphK = Math.max(0.25, Math.min(k, 1.4));
        ui.graphTx = 30 - minX * ui.graphK;
        ui.graphTy = 25 - minY * ui.graphK;
        applyT();
      };
      document.getElementById("wb-g-fit").onclick = fit;
      document.getElementById("wb-g-zoom-in").onclick = () => { ui.graphK = Math.min(2.5, ui.graphK * 1.2); applyT(); };
      document.getElementById("wb-g-zoom-out").onclick = () => { ui.graphK = Math.max(0.2, ui.graphK / 1.2); applyT(); };

      const svg = document.getElementById("wb-g-svg");
      let drag = null;
      svg.onmousedown = (e) => {
        if (e.target.closest("[data-gnode]")) return;
        drag = { x: e.clientX, y: e.clientY, tx: ui.graphTx, ty: ui.graphTy };
      };
      const move = (e) => { if (drag) { ui.graphTx = drag.tx + (e.clientX - drag.x) / ui.graphK; ui.graphTy = drag.ty + (e.clientY - drag.y) / ui.graphK; applyT(); } };
      const up = () => { drag = null; };
      window.addEventListener("mousemove", move);
      window.addEventListener("mouseup", up);
      svg.onwheel = (e) => { e.preventDefault(); ui.graphK = Math.max(0.2, Math.min(2.6, ui.graphK * (e.deltaY < 0 ? 1.12 : 0.89))); applyT(); };
      tabCleanup = () => { window.removeEventListener("mousemove", move); window.removeEventListener("mouseup", up); };

      box.onclick = (ev) => {
        const gk = ev.target.closest("[data-g-kind]");
        if (gk) {
          const k = gk.dataset.gKind;
          if (ui.graphKinds.includes(k)) ui.graphKinds = ui.graphKinds.filter((x) => x !== k);
          else ui.graphKinds.push(k);
          renderWbGraph(box);
          return;
        }
        const jump = ev.target.closest("[data-gnode-jump]");
        if (jump) {
          ui.graphSel = Number(jump.dataset.gnodeJump);
          const n = allNodes.find((x) => Number(x.nodeId) === ui.graphSel);
          if (n && !ui.graphKinds.includes(n.kind)) ui.graphKinds.push(n.kind);
          renderWbGraph(box);
          return;
        }
        const ga = ev.target.closest("[data-g-act]");
        if (ga) {
          if (ga.dataset.gAct === "sess") { ui.sessionKey = "intent:" + ga.dataset.iid; switchTab("chat"); }
          else if (ga.dataset.gAct === "idetail") openIntentDetailModal(Number(ga.dataset.iid));
          else if (ga.dataset.gAct === "fdetail") openFindingDetail(ga.dataset.fid);
          return;
        }
        const gn = ev.target.closest("[data-gnode]");
        if (gn) {
          ui.graphSel = Number(gn.dataset.gnode);
          renderWbGraph(box);
        }
      };
      const gq = document.getElementById("wb-g-q");
      let gtimer = null;
      gq.oninput = () => { ui.graphQ = gq.value; clearTimeout(gtimer); gtimer = setTimeout(() => { renderWbGraph(box); document.getElementById("wb-g-q").focus(); }, 250); };
      document.getElementById("wb-g-percol").onchange = (e) => { ui.graphPerCol = Number(e.target.value) || 16; renderWbGraph(box); };
    };

    // ---------------- 资产与范围 ----------------
    const renderWbAssets = (box) => {
      const d = wb;
      const q = ui.assetsQ.trim().toLowerCase();
      const assets = (d.assets || []).filter((a) => !q || (String(a.host) + " " + String(a.ip || "") + " " + String(a.service || "") + " " + String(a.fingerprint || "") + " " + String(a.port || "")).toLowerCase().includes(q));
      box.innerHTML =
        '<div class="wb-kpi-inline">' +
          '<span class="badge tier">测试资产 ' + (d.assets || []).length + "</span>" +
          '<span class="badge tier">测试范围 ' + (d.scopes || []).length + "</span>" +
          '<span class="badge tier">越界记录 ' + (d.scopeViolations || []).length + "</span>" +
          '<span class="badge tier">隔离区 ' + (d.quarantine || []).length + "</span>" +
          '<div class="ops" style="margin-left:auto"><button type="button" class="btn btn-xs" id="wbs-toggle">' + (ui.scopeFormOpen ? "收起范围表单" : "＋ 添加范围") + '</button><button type="button" class="btn btn-xs btn-primary" id="wba-toggle">' + (ui.assetFormOpen ? "收起资产表单" : "＋ 新增测试资产") + "</button></div>" +
        "</div>" +
        '<div class="card" id="wbs-form-card" style="' + (ui.scopeFormOpen ? "" : "display:none") + '"><div class="card-head"><b>新增测试范围</b></div><div class="card-body">' +
          '<div class="form-row"><input id="wbs-target" placeholder="目标（域名/IP/CIDR/URL）"/><select id="wbs-type"><option value="domain">domain</option><option value="host">host</option><option value="cidr">cidr</option><option value="url">url</option></select><button type="button" class="btn btn-sm btn-primary" id="wbs-add">添加范围</button></div>' +
          dataTable(["ID", "目标", "类型", "状态", "来源", "操作"], d.scopes || [], (s) =>
            '<tr><td class="mono">' + s.scopeId + '</td><td class="mono"><div class="wb-ell" title="' + esc(s.target) + '">' + esc(s.target) + "</div></td><td>" + esc(s.scopeType) + "</td><td>" + badge(s.state, s.state === "approved" ? "st-completed" : s.state === "rejected" ? "st-failed" : "tier") + "</td><td>" + esc(s.source) + '</td><td class="ops">' + (s.state === "pending" ? '<button class="btn btn-xs btn-primary" data-sdecide="' + s.scopeId + '" data-d="approve">批准</button><button class="btn btn-xs" data-sdecide="' + s.scopeId + '" data-d="reject">拒绝</button>' : "") + '<button class="btn btn-xs btn-danger" data-sdel="' + s.scopeId + '">删除</button></td></tr>',
          ) +
        "</div></div>" +
        '<div class="card"><div class="card-head"><b>测试资产（' + assets.length + " / " + (d.assets || []).length + '）</b><input id="wba-q" value="' + esc(ui.assetsQ) + '" placeholder="搜索主机 / IP / 端口 / 服务 / 指纹" class="wb-inline-search"/></div>' +
          (ui.assetFormOpen
            ? '<div class="wb-inline-panel"><div class="wb-asset-form"><input id="wba-host" placeholder="host（必填）"/><input id="wba-port" placeholder="port" type="number"/><input id="wba-proto" placeholder="protocol" value="http"/><input id="wba-svc" placeholder="service"/><input id="wba-fp" placeholder="fingerprint"/><button type="button" class="btn btn-sm btn-primary" id="wba-add">添加资产</button></div></div>'
            : '<div style="display:none"><input id="wba-host"/><input id="wba-port"/><input id="wba-proto" value="http"/><input id="wba-svc"/><input id="wba-fp"/><button type="button" id="wba-add"></button></div>') +
          '<div class="table-wrap"><table class="data wb-fixed-table"><colgroup><col style="width:76px"/><col style="width:220px"/><col style="width:68px"/><col style="width:76px"/><col style="width:120px"/><col style="width:auto"/><col style="width:100px"/><col style="width:86px"/></colgroup>' +
            "<thead><tr><th>ID</th><th>主机</th><th>端口</th><th>协议</th><th>服务</th><th>指纹</th><th>来源</th><th>操作</th></tr></thead><tbody>" +
            (assets.length ? assets.map((a) =>
              "<tr><td class='mono'>" + a.assetId + "</td><td class='mono'><div class='wb-ell' title='" + esc(a.host) + "'>" + esc(a.host) + "</div></td><td class='mono'>" + a.port + "</td><td>" + esc(a.protocol) + "</td><td>" + esc(a.service || "-") + "</td><td class='sub'><div class='wb-ell' title='" + esc(a.fingerprint || "") + "'>" + esc(a.fingerprint || "-") + "</div></td><td>" + esc(a.source || "-") + "</td><td class='ops'><button type='button' class='btn btn-xs btn-danger' data-adel='" + a.assetId + "'>删除</button></td></tr>",
            ).join("") : '<tr><td colspan="8" class="empty">暂无匹配资产</td></tr>') +
          "</tbody></table></div></div>" +
        '<div class="split">' +
          '<div class="card"><div class="card-head"><b>越界记录（' + (d.scopeViolations || []).length + '）</b></div><div class="card-body">' +
            dataTable(["时间", "目标", "原因"], (d.scopeViolations || []).slice(0, 30), (v) => '<tr><td class="mono">' + esc(String(v.createTime || "").slice(5, 16)) + '</td><td class="mono"><div class="wb-ell" style="max-width:200px" title="' + esc(v.host) + '">' + esc(v.host) + '</div></td><td><div class="wb-ell" style="max-width:320px" title="' + esc(v.reason) + '">' + esc(v.reason) + "</div></td></tr>") +
          "</div></div>" +
          '<div class="card"><div class="card-head"><b>隔离区（' + (d.quarantine || []).length + '）</b></div><div class="card-body">' +
            dataTable(["资产", "主机", "原因", "操作"], d.quarantine || [], (q) => '<tr><td class="mono">' + esc(q.asset) + "</td><td>" + esc(q.host) + "</td><td>" + esc(q.reason) + '</td><td class="ops"><button type="button" class="btn btn-xs" data-qdel="' + q.quarantineId + '">移出</button></td></tr>') +
          "</div></div>" +
        "</div>";

      document.getElementById("wbs-toggle").onclick = () => { ui.scopeFormOpen = !ui.scopeFormOpen; renderWbAssets(box); };
      document.getElementById("wba-toggle").onclick = () => { ui.assetFormOpen = !ui.assetFormOpen; renderWbAssets(box); };
      const aq = document.getElementById("wba-q");
      let aqt = null;
      aq.oninput = () => { ui.assetsQ = aq.value; clearTimeout(aqt); aqt = setTimeout(() => { renderWbAssets(box); const ni = document.getElementById("wba-q"); if (ni) { ni.focus(); ni.setSelectionRange(ni.value.length, ni.value.length); } }, 220); };
      document.getElementById("wbs-add").onclick = async () => {
        const target = document.getElementById("wbs-target").value.trim();
        if (!target) return toast("范围目标不能为空", "err");
        try {
          await api("/business/task/" + tid + "/scope", { method: "POST", body: { target, scopeType: document.getElementById("wbs-type").value } });
          toast("范围已添加"); await load({ keepScroll: true });
        } catch (e) { toast(e.message, "err"); }
      };
      document.getElementById("wba-add").onclick = async () => {
        const host = document.getElementById("wba-host").value.trim();
        if (!host) return toast("资产 host 不能为空", "err");
        try {
          await api("/business/task/" + tid + "/assets", { method: "POST", body: { host, port: Number(document.getElementById("wba-port").value) || 0, protocol: document.getElementById("wba-proto").value.trim(), service: document.getElementById("wba-svc").value.trim(), fingerprint: document.getElementById("wba-fp").value.trim() } });
          toast("资产已添加"); await load({ keepScroll: true });
        } catch (e) { toast(e.message, "err"); }
      };
      box.onclick = async (ev) => {
        const btn = ev.target.closest("button");
        if (!btn) return;
        const d2 = btn.dataset;
        try {
          if (d2.sdecide) { await api("/business/task/" + tid + "/scope/" + d2.sdecide + "/" + d2.d, { method: "POST" }); toast("已处理"); await load({ keepScroll: true }); }
          else if (d2.sdel) { if (confirm("删除该范围？")) { await api("/business/task/" + tid + "/scope/" + d2.sdel, { method: "DELETE" }); toast("已删除"); await load({ keepScroll: true }); } }
          else if (d2.adel) { if (confirm("删除该资产？")) { await api("/business/task/" + tid + "/assets/" + d2.adel, { method: "DELETE" }); toast("已删除"); await load({ keepScroll: true }); } }
          else if (d2.qdel) { await api("/business/task/" + tid + "/quarantine/" + d2.qdel, { method: "DELETE" }); toast("已移出隔离区"); await load({ keepScroll: true }); }
        } catch (e) { toast(e.message, "err"); }
      };
    };

    // ---------------- 问题 / 复测 ----------------
    const renderWbFindings = (box) => {
      const d = wb;
      box.innerHTML =
        '<div class="card"><div class="card-head"><b>任务漏洞（' + (d.findings || []).length + '）</b><span class="ops"><button type="button" class="btn btn-sm btn-primary" id="wbf-export">导出全部 Word zip</button><button type="button" class="btn btn-sm" data-wb-act="go-retests">进入复测中心</button><button type="button" class="btn btn-sm" id="wbf-reload">刷新</button></span></div><div class="card-body">' +
        dataTable(["ID", "标题", "等级", "证据", "状态", "CWE", "操作"], d.findings || [], (f) =>
          "<tr><td class='mono'>#" + f.findingId + "</td><td><div class='wb-ell' style='max-width:520px;font-weight:600' title='" + esc(f.title) + "'>" + esc(f.title) + "</div></td><td>" + sevBadge(f.severity) + "</td><td>" + badge(f.evidenceLevel, "tier") + "</td><td>" + esc(f.status) + "</td><td>" + esc(f.cwe || "-") + "</td><td class='ops'><button type='button' class='btn btn-xs btn-primary' data-fdetail='" + f.findingId + "'>详情</button><button type='button' class='btn btn-xs' data-fretest='" + f.findingId + "'>复测</button><button type='button' class='btn btn-xs' data-fdeepen='" + f.findingId + "'>深化验证</button></td></tr>",
        ) +
        "</div></div>" +
        ((d.inheritedFindings || []).length
          ? (() => {
              const groups = {};
              for (const f of d.inheritedFindings) { const k = String(f.sourceTaskId || ""); (groups[k] = groups[k] || []).push(f); }
              return '<div class="card"><div class="card-head"><b>来自关联任务的历史发现（' + d.inheritedFindings.length + ' 条 · 只读）</b></div><div class="card-body">' +
                Object.keys(groups).map((k) =>
                  '<div class="sub" style="margin:8px 0 4px">来自任务 #' + esc(k) + "（" + groups[k].length + " 条）</div>" +
                  dataTable(["ID", "标题", "等级", "证据", "状态"], groups[k], (f) =>
                    "<tr><td class='mono'>#" + f.findingId + "</td><td><div class='wb-ell' style='max-width:640px' title='" + esc(f.title) + "'>" + esc(f.title) + "</div></td><td>" + sevBadge(f.severity) + "</td><td>" + badge(f.evidenceLevel, "tier") + "</td><td>" + esc(f.status) + "</td></tr>",
                  )).join("") + "</div></div>";
            })()
          : "") +
        '<div class="card"><div class="card-head"><b>证据与附件（' + (d.evidences || []).length + '）</b></div><div class="card-body">' +
        dataTable(["ID", "类型", "标题", "SHA256", "时间"], (d.evidences || []).slice(0, 60), (e) => "<tr><td class='mono'>" + e.evidenceId + "</td><td>" + badge(e.kind, "tier") + "</td><td><div class='wb-ell' style='max-width:560px' title='" + esc(e.title) + "'>" + esc(e.title) + "</div></td><td class='mono'>" + esc((e.sha256 || "").slice(0, 16)) + '</td><td class="mono">' + esc(fmtTime(e.createTime)) + "</td></tr>") +
        "</div></div>";
      document.getElementById("wbf-export").onclick = async () => {
        try { await downloadWithAuth("/business/finding/export-zip?taskId=" + tid, "ruoyi-findings-" + tid + ".zip"); toast("已导出 Word zip"); } catch (e) { toast(e.message, "err"); }
      };
      document.getElementById("wbf-reload").onclick = () => load({ keepScroll: true });
      box.onclick = async (ev) => {
        const btn = ev.target.closest("button");
        if (!btn) return;
        const d2 = btn.dataset;
        try {
          if (d2.fdetail) openFindingDetail(d2.fdetail);
          else if (d2.fretest) openFindingDetail(d2.fretest, "retest");
          else if (ev.target.closest("[data-wb-act='go-retests']")) switchTab("retests");
          else if (d2.fdeepen) {
            const note = prompt("补充验证要求（可选）", "");
            const r = await api("/business/finding/" + d2.fdeepen + "/deepen", { method: "POST", body: { note: note || "" } });
            toast(r.msg);
            await load({ keepScroll: true });
          }
        } catch (e) { toast(e.message, "err"); }
      };
    };

    const renderWbRetests = (box) => {
      box.innerHTML = '<div class="loading">正在加载复测记录…</div>';
      const loadRet = async () => {
        try {
          const r = await api("/business/finding/retests/active?taskId=" + tid);
          retests = r.data || [];
          retestsLoaded = true;
        } catch { retests = []; }
        draw();
      };
      const isHigh = (s) => ["critical", "high", "严重", "高危"].includes(String(s || "").toLowerCase());
      const activeFindingIds = new Set(retests.filter((r) => !["confirmed", "false_positive"].includes(r.status)).map((r) => Number(r.findingId)));
      const draw = () => {
        const findings = wb.findings || [];
        const highPending = findings.filter((f) => isHigh(f.severity) && !activeFindingIds.has(Number(f.findingId)));
        const base = ui.retestMode === "pending" ? highPending : ui.retestMode === "records" ? [] : findings;
        const shownFindings = base.filter((f) => !ui.retestSev || String(f.severity).toLowerCase() === ui.retestSev);
        const recordRows = retests.filter((r) => !ui.retestSev || String(r.severity).toLowerCase() === ui.retestSev);
        const mode = ui.retestMode;

        let inner = "";
        if (mode === "records") {
          inner = dataTable(["ID", "漏洞", "等级", "状态", "证据", "备注", "时间", "操作"], recordRows, (r) =>
            "<tr><td class='mono'>#" + r.retestId + "</td><td><div class='wb-ell' style='max-width:380px' title='" + esc(r.findingTitle || "") + "'>" + esc(r.findingTitle || "#" + r.findingId) + "</div></td><td>" + sevBadge(r.severity || "info") + "</td><td>" + badge(r.status, "tier") + "</td><td>" + esc(r.evidenceLevel || "-") + "</td><td><div class='wb-ell' style='max-width:240px'>" + esc(r.note || "-") + "</div></td><td class='mono'>" + esc(String(r.createTime || "").slice(5, 16)) + "</td><td class='ops'><button type='button' class='btn btn-xs btn-primary' data-rt-open='" + r.findingId + "'>查看/再复测</button></td></tr>");
        } else {
          inner = shownFindings.map((f) =>
            '<div class="wb-retest-item"><label class="wb-retest-check"><input type="checkbox" data-rt-pick="' + f.findingId + '" checked/><span></span></label>' +
              sevBadge(f.severity) + '<div class="wb-ell wb-retest-title" title="' + esc(f.title) + '">' + esc(f.title) + '</div>' + badge(f.status || "-", "tier") +
              '<div class="ops"><button type="button" class="btn btn-xs" data-rt-open="' + f.findingId + '">复测记录</button><button type="button" class="btn btn-xs btn-primary" data-rt-auto="' + f.findingId + '">自动复测</button></div></div>',
          ).join("") || '<div class="empty" style="padding:32px">当前筛选下暂无待复测漏洞</div>';
        }

        box.innerHTML =
          '<div class="card"><div class="card-head wb-card-head-wrap"><b>' + (mode === "pending" ? "待复测（critical/high 且无进行中复测）：" + highPending.length + " 条" : mode === "records" ? "复测记录（" + retests.length + "）" : "选择漏洞（" + shownFindings.length + "）") + "</b>" +
            '<div class="ops"><button type="button" class="btn btn-xs btn-primary" data-wb-act="batch-retest">批量自动复测（选中项）</button><button type="button" class="btn btn-xs" data-wb-act="reload-retests">刷新</button></div></div>' +
            '<div class="wb-filter-bar"><div class="ops">' +
              [["pending", "待复测 (" + highPending.length + ")"], ["records", "复测记录 (" + retests.length + ")"], ["all", "全部漏洞 (" + findings.length + ")"]].map(([k, l]) => '<button type="button" class="btn btn-xs' + (mode === k ? " btn-primary" : "") + '" data-rt-mode="' + k + '">' + l + "</button>").join("") +
            '</div><div class="ops"><span class="sub">等级</span>' + [["", "全部"], ["critical", "严重"], ["high", "高危"], ["medium", "中危"], ["low", "低危"]].map(([s, l]) => '<button type="button" class="btn btn-xs' + (ui.retestSev === s ? " is-on" : "") + '" data-rt-sev="' + s + '">' + l + "</button>").join("") + "</div></div>" +
            '<div class="card-body">' + inner + "</div></div>";
      };
      box.onclick = async (ev) => {
        const m = ev.target.closest("[data-rt-mode]");
        if (m) { ui.retestMode = m.dataset.rtMode; draw(); return; }
        const s = ev.target.closest("[data-rt-sev]");
        if (s) { ui.retestSev = s.dataset.rtSev; draw(); return; }
        const open = ev.target.closest("[data-rt-open]");
        if (open) { openFindingDetail(open.dataset.rtOpen, "retest"); return; }
        const auto = ev.target.closest("[data-rt-auto]");
        if (auto) {
          try {
            toast("正在自动复测…");
            const r = await api("/business/finding/" + auto.dataset.rtAuto + "/auto-retest", { method: "POST", body: {} });
            const dd = r.data || {};
            toast("自动复测：" + (dd.status || "") + "（HTTP " + (dd.httpStatus ?? "-") + "）");
            await loadRet();
          } catch (e) { toast(e.message, "err"); }
          return;
        }
        const actBtn = ev.target.closest("[data-wb-act]");
        if (actBtn) {
          if (actBtn.dataset.wbAct === "reload-retests") { box.innerHTML = '<div class="loading">正在刷新…</div>'; await loadRet(); }
          else if (actBtn.dataset.wbAct === "batch-retest") {
            const ids = [...box.querySelectorAll("[data-rt-pick]:checked")].map((x) => Number(x.dataset.rtPick));
            if (!ids.length) return toast("请先勾选要复测的漏洞", "err");
            if (!confirm("对选中的 " + ids.length + " 个漏洞依次执行自动复测（回放流量）？")) return;
            let ok = 0, fail = 0;
            for (const id of ids) {
              try { await api("/business/finding/" + id + "/auto-retest", { method: "POST", body: {} }); ok++; } catch { fail++; }
            }
            toast("批量复测完成：成功 " + ok + "，失败 " + fail, fail ? "err" : "");
            await loadRet();
          }
        }
      };
      if (retestsLoaded) draw();
      else loadRet();
    };

    // ---------------- 证据附件 / 流量 / 覆盖图 ----------------
    const renderWbArtifacts = (box) => {
      box.innerHTML =
        '<div class="card"><div class="card-head wb-card-head-wrap"><b>证据附件</b><span id="wba-quota" class="hint">加载中…</span><div class="toolbar">' +
        '<button type="button" class="btn btn-sm btn-primary" id="wba-upload-btn">📎 上传附件</button><input type="file" id="wba-file" style="display:none"/>' +
        '<button type="button" class="btn btn-sm" id="wba-export">下载证据包（zip）</button><button type="button" class="btn btn-sm" id="wba-refresh">刷新</button></div></div>' +
        '<div class="card-body"><div id="wba-list"><div class="loading">加载中…</div></div></div></div>';
      const loadList = async () => {
        try {
          const r = await api("/business/task/" + tid + "/artifacts");
          const rows = (r.data && r.data.rows) || [];
          const q = (r.data && r.data.quota) || {};
          const qb = document.getElementById("wba-quota");
          if (qb) qb.innerHTML = badge("数量 " + (q.count ?? rows.length) + " / " + ((q.maxCount ?? 0) > 0 ? q.maxCount : "不限"), "tier") + " " + badge("容量 " + fmtSizeBytes(q.usedBytes ?? 0) + " / " + ((q.maxBytes ?? 0) > 0 ? fmtSizeBytes(q.maxBytes) : "不限"), "tier");
          const lb = document.getElementById("wba-list");
          if (!lb) return;
          lb.innerHTML = dataTable(["ID", "文件名", "类型", "大小", "漏洞", "时间", "操作"], rows, (a) => {
            const name = a.filename || "";
            const img = /\.(png|jpe?g|gif|webp|bmp)$/i.test(name) || String(a.contentType || "").startsWith("image/");
            const doc = /\.(pdf|docx?|xlsx?|pptx?|rtf|odt|ods|odp)$/i.test(name);
            const data = /\.(json|jsonl|ndjson|csv|tsv|txt|log|xml|ya?ml|sql|html|gz|zip)$/i.test(name);
            return "<tr><td class='mono'>#" + a.artifactId + "</td><td><div class='wb-ell' style='max-width:340px;font-weight:600' title='" + esc(name) + "'>" + esc(name) + "</div><div class='sub mono'>" + esc((a.sha256 || "").slice(0, 12)) + "</div></td><td>" + badge(a.kind || "-", "tier") + "</td><td class='mono'>" + fmtSizeBytes(a.size) + "</td><td>" + (a.findingId ? "#" + a.findingId : "-") + "</td><td class='mono'>" + esc(fmtTime(a.createTime)) + "</td><td class='ops'>" +
              (img || doc ? '<button type="button" class="btn btn-xs btn-primary" data-apv="' + a.artifactId + '" data-apv-name="' + esc(name) + '">预览</button>' : "") +
              (data ? '<button type="button" class="btn btn-xs" data-adata="' + a.artifactId + '" data-adata-name="' + esc(name) + '">数据查看</button>' : "") +
              '<button type="button" class="btn btn-xs" data-adl="' + a.artifactId + '" data-adl-name="' + esc(name) + '">下载</button><button type="button" class="btn btn-xs btn-danger" data-adel="' + a.artifactId + '">删除</button></td></tr>';
          }, "暂无附件；点击「上传附件」添加证据文件（支持图片 / PDF / Office / JSON / CSV / 文本 / zip / gz）");
        } catch (e) {
          const lb = document.getElementById("wba-list");
          if (lb) lb.innerHTML = '<div class="banner banner-warn">' + esc(e.message) + "</div>";
        }
      };
      loadList();
      document.getElementById("wba-refresh").onclick = loadList;
      document.getElementById("wba-export").onclick = async () => {
        try { await downloadWithAuth("/business/task/" + tid + "/artifacts/export", "task-" + tid + "-artifacts.zip"); toast("证据包已开始下载"); } catch (e) { toast(e.message, "err"); }
      };
      const fi = document.getElementById("wba-file");
      document.getElementById("wba-upload-btn").onclick = () => fi.click();
      fi.onchange = async () => {
        const f = fi.files && fi.files[0];
        if (!f) return;
        try {
          const fd = new FormData();
          fd.append("file", f, f.name);
          toast("上传中：" + f.name);
          await apiMultipart("/business/task/" + tid + "/artifacts", fd);
          toast("已上传：" + f.name);
          loadList();
        } catch (e) { toast(e.message, "err"); }
        fi.value = "";
      };
      box.onclick = async (ev) => {
        const btn = ev.target.closest("button");
        if (!btn) return;
        const d = btn.dataset;
        try {
          if (d.apv) await openArtifactPreviewModal(Number(d.apv), d.apvName || "");
          else if (d.adata) await openArtifactDataModal(Number(d.adata), d.adataName || "");
          else if (d.adl) await downloadWithAuth("/business/artifact/" + d.adl + "/download", d.adlName || "artifact");
          else if (d.adel && btn.hasAttribute("data-adel")) {
            if (!confirm("确认删除该附件？")) return;
            await api("/business/artifact/" + d.adel, { method: "DELETE" });
            toast("已删除");
            loadList();
          }
        } catch (e) { toast(e.message, "err"); }
      };
    };

    const renderWbTraffic = (box) => {
      box.innerHTML =
        '<div class="card"><div class="card-head wb-card-head-wrap"><b>任务流量（' + (wb.trafficCount ?? 0) + '）</b><span class="ops">' +
          '<button type="button" class="btn btn-sm" id="wbt-open">打开流量工作台</button><button type="button" class="btn btn-sm" id="wbt-export">导出 JSON</button></span></div>' +
          '<div class="wb-filter-bar">' +
            '<input id="wbt-q" placeholder="搜索 URL / Host / ID" value="' + esc(ui.trafficQ) + '" style="flex:1;min-width:180px"/>' +
            '<select id="wbt-method"><option value="">全部方法</option>' + ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"].map((m) => '<option value="' + m + '"' + (ui.trafficMethod === m ? " selected" : "") + ">" + m + "</option>").join("") + "</select>" +
            '<select id="wbt-limit">' + [50, 100, 200].map((n) => '<option value="' + n + '"' + (ui.trafficLimit === n ? " selected" : "") + ">最近 " + n + " 条</option>").join("") + "</select>" +
            '<button type="button" class="btn btn-sm" id="wbt-reload">刷新</button>' +
            '<span class="hint" id="wbt-count"></span>' +
          "</div>" +
          '<div class="card-body"><div id="wbt-list"><div class="loading">正在加载最近 ' + ui.trafficLimit + ' 条流量…</div></div></div></div>';
      document.getElementById("wbt-open").onclick = () => (location.hash = "#/traffic?task=" + tid);
      document.getElementById("wbt-export").onclick = async () => {
        try { await downloadWithAuth("/business/traffic/export?taskId=" + tid, "ruoyi-traffic-" + tid + ".json"); } catch (e) { toast(e.message, "err"); }
      };
      let trafficRows = [];
      const renderTrafficRows = () => {
        const box2 = document.getElementById("wbt-list");
        if (!box2 || !box.isConnected) return;
        const q = ui.trafficQ.trim().toLowerCase();
        const rows = trafficRows.filter((x) => {
          if (ui.trafficMethod && String(x.method || "").toUpperCase() !== ui.trafficMethod) return false;
          if (!q) return true;
          return String(x.url || "").toLowerCase().includes(q) || String(x.host || "").toLowerCase().includes(q) || String(x.trafficId) === q;
        });
        const cnt = document.getElementById("wbt-count");
        if (cnt) cnt.textContent = "显示 " + rows.length + " / 已加载 " + trafficRows.length + " 条";
        box2.innerHTML = dataTable(["ID", "方法", "URL", "状态", "来源", "耗时", "时间", "操作"], rows, (x) =>
          "<tr><td class='mono'>#" + x.trafficId + "</td><td>" + badge(x.method, "tier") + "</td><td class='mono'><div class='wb-ell' style='max-width:520px' title='" + esc(x.url) + "'>" + esc(x.url) + "</div></td><td>" + badge(String(x.statusCode), x.statusCode && x.statusCode < 400 ? "st-completed" : "st-failed") + "</td><td>" + esc(x.source || "-") + "</td><td class='mono'>" + (x.elapsedMs ?? 0) + "ms</td><td class='mono'>" + esc(String(x.createTime || "").slice(11, 19) || "-") + "</td><td class='ops'><button type='button' class='btn btn-xs' data-tx='" + x.trafficId + "'>查看</button></td></tr>");
        box2.onclick = (ev) => {
          const b = ev.target.closest("button[data-tx]");
          if (b) openTrafficExchangeModal(b.dataset.tx);
        };
      };
      const loadTraffic = () => {
        const lb = document.getElementById("wbt-list");
        if (lb) lb.innerHTML = '<div class="loading">正在加载最近 ' + ui.trafficLimit + ' 条流量…</div>';
        api("/business/traffic/list?taskId=" + tid + "&limit=" + ui.trafficLimit).then((r) => {
          trafficRows = Array.isArray(r.data) ? r.data : ((r.data && r.data.rows) || []);
          renderTrafficRows();
        }).catch((e) => {
          const box2 = document.getElementById("wbt-list");
          if (box2 && box.isConnected) box2.innerHTML = '<div class="empty">' + esc(e.message) + '</div><div class="ops" style="margin-top:8px"><button type="button" class="btn btn-sm" id="wbt-retry">重试</button></div>';
          const rt = document.getElementById("wbt-retry");
          if (rt) rt.onclick = loadTraffic;
        });
      };
      let qTimer = null;
      const wq = document.getElementById("wbt-q");
      if (wq) wq.oninput = () => { ui.trafficQ = wq.value; clearTimeout(qTimer); qTimer = setTimeout(renderTrafficRows, 150); };
      const wm = document.getElementById("wbt-method");
      if (wm) wm.onchange = () => { ui.trafficMethod = wm.value; renderTrafficRows(); };
      const wl = document.getElementById("wbt-limit");
      if (wl) wl.onchange = () => { ui.trafficLimit = Number(wl.value) || 50; loadTraffic(); };
      document.getElementById("wbt-reload").onclick = loadTraffic;
      loadTraffic();
    };

    const renderWbCoverage = (box) => {
      box.innerHTML = '<div class="card"><div class="card-body"><div class="loading">加载覆盖图…</div></div></div>';
      api("/business/task/" + tid + "/coverage-graph").then((r) => {
        if (!box.isConnected) return;
        const d = r.data || {};
        const st = d.stats || {};
        box.innerHTML =
          '<div class="wb-kpi-grid">' +
            '<div class="card wb-kpi"><div class="wb-kpi-lbl">资产总数</div><div class="wb-kpi-val">' + (st.assets ?? 0) + "</div></div>" +
            '<div class="card wb-kpi"><div class="wb-kpi-lbl">已覆盖</div><div class="wb-kpi-val">' + (st.covered ?? 0) + "</div></div>" +
            '<div class="card wb-kpi"><div class="wb-kpi-lbl">未测试</div><div class="wb-kpi-val">' + (st.untested ?? 0) + "</div></div>" +
            '<div class="card wb-kpi"><div class="wb-kpi-lbl">意图 / 漏洞</div><div class="wb-kpi-val">' + (st.intents ?? 0) + " <small>/ " + (st.findings ?? 0) + "</small></div></div>" +
          "</div>" +
          '<div class="card"><div class="card-head"><b>覆盖图谱</b><span class="hint">资产 × 意图 × 漏洞（yields / covers）</span></div><div class="card-body">' + coverageGraphSvg(d) + "</div></div>" +
          '<div class="card"><div class="card-head"><b>覆盖矩阵</b></div><div class="card-body">' +
          dataTable(["资产", "端口", "协议", "服务", "覆盖状态", "已覆盖意图", "漏洞"], (d.nodes || []).filter((n) => n.kind === "asset"), (n) =>
            "<tr><td class='mono'>" + esc(n.host) + "</td><td>" + n.port + "</td><td>" + esc(n.protocol) + "</td><td>" + esc(n.service || "-") + "</td><td>" + badge(n.coverage, n.coverage === "finding" ? "st-failed" : n.coverage === "done" ? "st-completed" : "tier") + "</td><td>" + (n.doneIntents ?? 0) + "</td><td>" + (n.findings ?? 0) + "</td></tr>",
          ) + "</div></div>";
      }).catch((e) => {
        if (!box.isConnected) return;
        box.innerHTML = '<div class="card"><div class="card-body"><div class="banner banner-warn">' + esc(e.message) + '</div><button type="button" class="btn btn-sm" id="wb-cov-retry" style="margin-top:8px">重新加载</button></div></div>';
        const rb = document.getElementById("wb-cov-retry");
        if (rb) rb.onclick = () => renderWbCoverage(box);
      });
    };

    // ---------------- 拦截与审批（修复原表头/单元格错位） ----------------
    const renderWbIntercept = (box) => {
      const d = wb;
      const rules = d.interceptRules || [];
      const pending = d.pendingApprovals || [];
      box.innerHTML =
        '<div class="card"><div class="card-head"><b>待审批队列（' + pending.length + '）</b><button type="button" class="btn btn-xs" id="wbi-reload">刷新</button></div><div class="card-body">' +
          dataTable(["ID", "类型", "动作", "载荷", "规则", "发起人", "时间", "操作"], pending, (p) =>
            "<tr><td class='mono'>" + p.pendingId + "</td><td>" + esc(p.kind || "-") + "</td><td>" + badge(p.action || p.layer || "ask", p.action === "block" ? "st-failed" : "tier") + "</td><td class='mono'><div class='wb-ell' style='max-width:340px' title='" + esc(p.payload) + "'>" + esc(p.payload) + "</div></td><td>" + esc(p.ruleName || p.layer || "-") + "</td><td>" + esc(p.requestedBy || "-") + "</td><td class='mono'>" + esc(fmtTime(p.createTime)) + "</td><td class='ops'><button type='button' class='btn btn-xs btn-primary' data-pdecide='" + p.pendingId + "' data-approve='1'>批准</button><button type='button' class='btn btn-xs btn-danger' data-pdecide='" + p.pendingId + "' data-approve='0'>拒绝</button></td></tr>",
          ) +
        "</div></div>" +
        '<div class="card"><div class="card-head"><b>拦截规则（内置 + 任务级 · ' + rules.length + '）</b><button type="button" class="btn btn-xs btn-primary" id="wbr-toggle">' + (ui.ruleFormOpen ? "收起表单" : "＋ 新增任务级规则") + "</button></div>" +
          '<div class="wb-inline-panel" id="wbr-panel" style="' + (ui.ruleFormOpen ? "" : "display:none") + '"><div class="wb-rule-form">' +
            '<input id="wbr-name" placeholder="规则名称"/><select id="wbr-kind"><option value="command">command</option><option value="http">http</option><option value="asset">asset</option></select><input id="wbr-pattern" placeholder="匹配模式（支持 * 通配）"/><select id="wbr-action"><option value="ask">ask</option><option value="block">block</option><option value="log">log</option><option value="allow">allow</option></select><button type="button" class="btn btn-sm btn-primary" id="wbr-add">新增规则</button>' +
          "</div></div>" +
          '<div class="card-body">' +
          dataTable(["ID", "名称", "类型", "模式", "动作", "启用", "范围", "操作"], rules, (r) =>
            "<tr><td class='mono'>" + r.ruleId + "</td><td><div class='wb-ell' style='max-width:180px' title='" + esc(r.ruleName) + "'>" + esc(r.ruleName) + "</div></td><td>" + esc(r.ruleKind) + "</td><td class='mono'><div class='wb-ell' style='max-width:240px' title='" + esc(r.pattern) + "'>" + esc(r.pattern) + "</div></td><td>" + badge(r.action, r.action === "block" ? "st-failed" : "tier") + "</td><td>" + (r.enabled ? "是" : "否") + "</td><td>" + (r.taskId ? "任务级" : "内置/全局") + "</td><td class='ops'><button type='button' class='btn btn-xs' data-rtoggle='" + r.ruleId + "'>启停</button>" + (r.taskId === tid && !r.builtin ? "<button type='button' class='btn btn-xs btn-danger' data-rdel='" + r.ruleId + "'>删除</button>" : "") + "</td></tr>",
          ) +
        "</div></div>";
      document.getElementById("wbi-reload").onclick = () => load({ keepScroll: true });
      document.getElementById("wbr-toggle").onclick = () => { ui.ruleFormOpen = !ui.ruleFormOpen; renderWbIntercept(box); };
      document.getElementById("wbr-add").onclick = async () => {
        try {
          await api("/business/task/" + tid + "/intercept-rules", { method: "POST", body: { ruleName: document.getElementById("wbr-name").value.trim(), ruleKind: document.getElementById("wbr-kind").value, pattern: document.getElementById("wbr-pattern").value.trim(), action: document.getElementById("wbr-action").value } });
          toast("规则已添加"); await load({ keepScroll: true });
        } catch (e) { toast(e.message, "err"); }
      };
      box.onclick = async (ev) => {
        const btn = ev.target.closest("button");
        if (!btn) return;
        const d2 = btn.dataset;
        try {
          if (d2.rtoggle) { await api("/business/task/" + tid + "/intercept-rules/" + d2.rtoggle + "/toggle", { method: "POST" }); await load({ keepScroll: true }); }
          else if (d2.rdel) { if (confirm("删除该规则？")) { await api("/business/task/" + tid + "/intercept-rules/" + d2.rdel, { method: "DELETE" }); toast("已删除"); await load({ keepScroll: true }); } }
          else if (d2.pdecide) { await api("/business/intercept/pending/" + d2.pdecide + "/decide", { method: "POST", body: { approve: d2.approve === "1", remark: "工作台审批" } }); toast("审批已处理"); await load({ keepScroll: true }); }
        } catch (e) { toast(e.message, "err"); }
      };
    };

    // ---------------- 报告 ----------------
    const renderWbReports = (box) => {
      const d = wb;
      box.innerHTML =
        '<div class="card"><div class="card-head"><b>报告（' + (d.reports || []).length + '）</b><button type="button" class="btn btn-sm btn-primary" id="wbrp-gen">生成中文报告</button></div><div class="card-body">' +
        dataTable(["ID", "标题", "风险", "漏洞数", "状态", "时间", "操作"], d.reports || [], (r) =>
          "<tr><td class='mono'>#" + r.reportId + "</td><td><div class='wb-ell' style='max-width:360px;font-weight:600' title='" + esc(r.title) + "'>" + esc(r.title) + "</div></td><td>" + badge(r.riskLevel, r.riskLevel === "高危" || r.riskLevel === "严重" ? "sev-high" : "tier") + "</td><td>" + r.findingCount + "</td><td>" + esc(r.status) + "</td><td class='mono'>" + esc(fmtTime(r.createTime)) + "</td><td class='ops'><button type='button' class='btn btn-xs btn-primary' data-rpview='" + r.reportId + "'>查看</button><button type='button' class='btn btn-xs' data-rpmd='" + r.reportId + "' title='导出 Markdown'>MD</button><button type='button' class='btn btn-xs' data-rpdocx='" + r.reportId + "' title='导出 Word 报告（每步含 HTTP 数据包与 Burp 风格截图）'>Word</button><button type='button' class='btn btn-xs' data-rpzip='" + r.reportId + "' title='导出每漏洞一个 docx 的压缩包'>docx包</button><button type='button' class='btn btn-xs' data-rpver='" + r.reportId + "'>版本</button></td></tr>",
        ) + "</div></div>";
      document.getElementById("wbrp-gen").onclick = async () => {
        try {
          const r = await api("/business/report/generate", { method: "POST", body: { taskId: tid } });
          toast("报告已生成 #" + r.data.reportId);
          await load({ keepScroll: true });
        } catch (e) { toast(e.message, "err"); }
      };
      box.onclick = async (ev) => {
        const btn = ev.target.closest("button");
        if (!btn) return;
        const d2 = btn.dataset;
        try {
          if (d2.rpview) {
            const r = await api("/business/report/" + d2.rpview);
            openModal(r.data.title, '<div class="meta-row">' + badge("风险 " + r.data.riskLevel, "sev-high") + badge("漏洞 " + r.data.findingCount, "tier") + '</div><div class="md-body">' + mdLite(r.data.content) + "</div>", true);
          } else if (d2.rpmd) { await downloadWithAuth("/business/report/export/" + d2.rpmd, "ruoyi-report-" + d2.rpmd + ".md"); toast("已导出 Markdown"); }
          else if (d2.rpdocx) { await downloadWithAuth("/business/report/export/" + d2.rpdocx + "?format=docx", "ruoyi-report-" + d2.rpdocx + ".docx"); toast("已导出 Word 报告"); }
          else if (d2.rpzip) { await downloadWithAuth("/business/report/" + d2.rpzip + "/docx-zip", "ruoyi-report-" + d2.rpzip + "-docx.zip"); toast("已导出 zip"); }
          else if (d2.rpver) {
            const r = await api("/business/report/" + d2.rpver + "/versions");
            openModal("报告版本", dataTable(["版本", "标题", "风险", "漏洞", "时间"], r.data || [], (v) => "<tr><td>v" + v.version + "</td><td>" + esc(v.title) + "</td><td>" + esc(v.riskLevel) + "</td><td>" + v.findingCount + "</td><td class='mono'>" + esc(v.createTime) + "</td></tr>"));
          }
        } catch (e) { toast(e.message, "err"); }
      };
    };

    // ---------------- 设置 ----------------
    const renderWbSettings = (box) => {
      const d = wb;
      const pp = d.programProfile || {};
      const llm = d.llm || {};
      const profiles = llm.profiles || [];
      box.innerHTML =
        '<div class="wb-settings-grid">' +
        '<div class="card"><div class="card-head"><b>任务级 LLM 配置链</b><span class="hint">多选并排序；按列表顺序故障转移，第一项为当前配置</span></div><div class="card-body">' +
          '<div class="form-stack"><div id="wb-llm-chain"></div>' +
          '<div class="ops"><button type="button" class="btn btn-primary btn-sm" id="wb-llm-save">保存配置链</button><button type="button" class="btn btn-sm" id="wb-to-llm-2">前往 LLM 通道池</button></div>' +
          '<details class="wb-detail-fold"><summary>查看角色路由解析快照（只读）</summary><pre class="code">' + esc(JSON.stringify(llm.resolution || {}, null, 2)) + "</pre></details></div></div></div>" +
        '<div class="card"><div class="card-head"><b>Program Profile（范围与速率硬约束）</b></div><div class="card-body">' +
          '<div class="form-stack">' +
          '<div class="form-row"><input id="pp-name" placeholder="Program 名称" value="' + esc(pp.programName || "") + '"/><input id="pp-platform" placeholder="平台（如 SRC）" value="' + esc(pp.platform || "") + '"/><input id="pp-bb" placeholder="X-Bug-Bounty 头" value="' + esc(pp.bugBounty || "") + '"/></div>' +
          '<div class="form-row"><input id="pp-allowed" placeholder="allowedHosts（JSON 数组或逗号分隔）" value="' + esc(JSON.stringify(pp.allowedHosts || [])) + '"/><input id="pp-denied" placeholder="deniedHosts（JSON 数组）" value="' + esc(JSON.stringify(pp.deniedHosts || [])) + '"/></div>' +
          '<div class="form-row"><input id="pp-rps" placeholder="rps 限速" value="' + (pp.rps ?? 0) + '"/><input id="pp-conc" placeholder="maxConcurrent" value="' + (pp.maxConcurrent ?? 2) + '"/><input id="pp-ws" placeholder="windowStart" value="' + esc(pp.windowStart || "") + '"/><input id="pp-we" placeholder="windowEnd" value="' + esc(pp.windowEnd || "") + '"/><label class="wb-inline-check"><input type="checkbox" id="pp-dry"' + (pp.dryRun ? " checked" : "") + "/> dryRun</label></div>" +
          '<div><button type="button" class="btn-primary btn btn-sm" id="pp-save">保存 Program Profile</button></div></div></div></div>' +
        '<div class="card"><div class="card-head"><b>任务元数据</b></div><div class="card-body"><div class="form-row"><input id="wb-meta-cat" placeholder="分类" value="' + esc(d.task.category || "") + '"/><input id="wb-meta-tags" placeholder="标签（逗号分隔）" value="' + esc(d.task.tags || "") + '"/><input id="wb-meta-remark" placeholder="备注" value="' + esc(d.task.remark || "") + '"/><button type="button" class="btn btn-sm btn-primary" id="wb-meta-save">保存</button></div></div></div>' +
        "</div>";

      const parseArr = (s) => {
        const t = s.trim();
        if (!t) return [];
        try { const v = JSON.parse(t); if (Array.isArray(v)) return v; } catch {}
        return t.split(",").map((x) => x.trim().replace(/^["']|["']$/g, "")).filter(Boolean);
      };
      document.getElementById("pp-save").onclick = async () => {
        try {
          await api("/business/task/" + tid + "/program-profile", {
            method: "PUT",
            body: {
              programName: document.getElementById("pp-name").value.trim(),
              platform: document.getElementById("pp-platform").value.trim(),
              bugBounty: document.getElementById("pp-bb").value.trim(),
              allowedHosts: parseArr(document.getElementById("pp-allowed").value),
              deniedHosts: parseArr(document.getElementById("pp-denied").value),
              rps: Number(document.getElementById("pp-rps").value) || 0,
              maxConcurrent: Number(document.getElementById("pp-conc").value) || 2,
              windowStart: document.getElementById("pp-ws").value.trim(),
              windowEnd: document.getElementById("pp-we").value.trim(),
              dryRun: document.getElementById("pp-dry").checked,
            },
          });
          toast("Program Profile 已保存");
          await load({ keepScroll: true });
        } catch (e) { toast(e.message, "err"); }
      };
      let wbChainCtl = null;
      const wbChainHost = document.getElementById("wb-llm-chain");
      if (wbChainHost && llmChain) {
        wbChainCtl = llmChain.mount(wbChainHost, {
          profiles: profiles.map((p) => ({ profileId: p.profileId, profileName: p.profileName, model: p.model, isDefault: !!p.isDefault, status: p.status, missing: !!p.missing })),
          value: Array.isArray(llm.profileIds) && llm.profileIds.length ? llm.profileIds : (llm.boundProfileId ? [llm.boundProfileId] : []),
          activeId: llm.activeProfileId || llm.boundProfileId || 0,
          inputId: "wb-llm-chain-input",
        });
      }
      document.getElementById("wb-llm-save").onclick = async () => {
        try {
          const cv = wbChainCtl ? wbChainCtl.getValue() : { profileIds: [], activeProfileId: 0 };
          await api("/business/task/" + tid + "/llm", { method: "PUT", body: { profileIds: cv.profileIds, activeProfileId: cv.activeProfileId } });
          toast("LLM 配置链已保存");
          await load({ keepScroll: true });
        } catch (e) { toast(e.message, "err"); }
      };
      document.getElementById("wb-meta-save").onclick = async () => {
        try {
          await api("/business/task/" + tid + "/meta", { method: "PUT", body: { category: document.getElementById("wb-meta-cat").value.trim(), tags: document.getElementById("wb-meta-tags").value.trim(), remark: document.getElementById("wb-meta-remark").value.trim() } });
          toast("元数据已保存");
          await load({ keepScroll: true });
        } catch (e) { toast(e.message, "err"); }
      };
      document.getElementById("wb-to-llm-2").onclick = () => (location.hash = "#/llm");
    };

    // ---------------- 顶栏快捷弹窗：LLM 配置链 / 规划纠偏 / 旁路提问 ----------------
    function openLlmModal() {
      const llm = (wb && wb.llm) || {};
      const profiles = llm.profiles || [];
      const exhausted = Boolean(llm.chainExhausted);
      openModal("任务 #" + tid + " · LLM 配置链",
        '<div class="form-stack">' +
          '<p class="sub">调整顺序或当前配置后，从下一次 LLM 调用开始生效；终态任务只影响后续主 Agent 对话。</p>' +
          (exhausted ? '<div class="banner banner-warn">配置链额度已耗尽，任务已硬停。保存配置链可重置故障状态并自动重开阻塞意图。</div>' : "") +
          '<div id="wbl-host"></div>' +
          '<div class="ops"><button type="button" class="btn btn-primary btn-sm" id="wbl-save">' + (exhausted ? "保存并重置" : "保存配置链") + '</button><button type="button" class="btn btn-sm" id="wbl-go-settings">打开完整设置</button></div>' +
        "</div>", true);
      noDirtyModal();
      const host = document.getElementById("wbl-host");
      const ctl = llmChain && host
        ? llmChain.mount(host, {
            profiles: profiles.map((p) => ({ profileId: p.profileId, profileName: p.profileName, model: p.model, isDefault: !!p.isDefault, status: p.status, missing: !!p.missing })),
            value: Array.isArray(llm.profileIds) && llm.profileIds.length ? llm.profileIds : (llm.boundProfileId ? [llm.boundProfileId] : []),
            activeId: llm.activeProfileId || llm.boundProfileId || 0,
            inputId: "wbl-chain-input",
          })
        : null;
      document.getElementById("wbl-save").onclick = async () => {
        try {
          const cv = ctl ? ctl.getValue() : { profileIds: llm.profileIds || [], activeProfileId: llm.activeProfileId || llm.boundProfileId || 0 };
          await api("/business/task/" + tid + "/llm", { method: "PUT", body: { profileIds: cv.profileIds, activeProfileId: cv.activeProfileId } });
          closeModal();
          toast("LLM 配置链已保存");
          await load({ keepScroll: true });
        } catch (e) { toast(e.message, "err"); }
      };
      document.getElementById("wbl-go-settings").onclick = () => { closeModal(); switchTab("settings"); };
    }

    function openSteerModal(mode = "steer") {
      const initialTab = mode === "plan" ? "plan" : "steer";
      let activeSub = initialTab;
      const presets = [
        "优先推进当前立足点的提权与验证，避免重复扫描。",
        "收敛探测范围，严格限制在已批准目标内，禁止越界扫描。",
        "暂停低价值分支，先总结已有事实与当前阻塞点。",
        "优先复测已有高危发现，补齐 L3 证据链。",
      ];
      const openSummaries = () => (wb.intents || []).filter((i) => i.state === "open" || i.state === "pending").map((i) => String(i.summary || "").trim()).filter(Boolean);
      let planDraft = openSummaries().join("\n");
      let steerDraft = "";

      openModal("规划纠偏与计划评审 · 任务 #" + tid,
        '<div class="form-stack">' +
          '<div class="tabs" id="wb-st-tabs" style="margin-bottom:4px">' +
            '<button type="button" class="tab' + (initialTab === "steer" ? " active" : "") + '" data-st-sub="steer">纠偏与广播</button>' +
            '<button type="button" class="tab' + (initialTab === "plan" ? " active" : "") + '" data-st-sub="plan">计划评审 / 编排</button>' +
          "</div>" +
          '<div id="wb-st-body"></div>' +
        "</div>", true);
      noDirtyModal();

      const syncSubTabs = () => {
        const tabs = document.getElementById("wb-st-tabs");
        if (tabs) tabs.querySelectorAll("[data-st-sub]").forEach((b) => b.classList.toggle("active", b.dataset.stSub === activeSub));
      };

      const savePlan = async (approve) => {
        const ta = document.getElementById("wb-plan-editor");
        const text = ta ? ta.value : planDraft;
        const intents = text.split("\n").map((x) => x.trim()).filter(Boolean);
        if (!intents.length && !confirm("当前计划为空。确认提交（仅当勾选了批准启动时才会启动引擎，且仍需有待执行意图）？")) return;
        const body = approve ? { intents, approve: true } : { intents, approve: false };
        const r = await api("/business/task/" + tid + "/plan-review", { method: "POST", body });
        toast(r.msg || (approve ? "计划已批准并启动引擎" : "计划已保存（待批准）"));
        closeModal();
        await load({ keepScroll: true });
      };

      const renderSub = () => {
        const bodyEl = document.getElementById("wb-st-body");
        if (!bodyEl) return;
        syncSubTabs();
        if (activeSub === "steer") {
          const recent = (wb.hints || []).filter((h) => h.kind !== "intent").slice(0, 6);
          bodyEl.innerHTML =
            '<div class="form-stack">' +
              '<p class="sub">实时纠偏 hint 注入下一轮规划/执行前；全员广播会通知所有正在运行的 Worker。</p>' +
              '<div class="wb-preset-row">' +
                ["优先推进当前立足点的提权与验证，避免重复扫描", "收敛探测范围，严格限制在已批准目标内", "暂停低价值分支，先总结已有事实与阻塞点", "优先复测已有高危发现，补齐 L3 证据"].map((s, i) => '<button type="button" class="btn btn-xs" data-st-preset="' + i + '">' + esc(s.slice(0, 14)) + "…</button>").join("") +
              "</div>" +
              '<textarea id="wb-steer-input" rows="4" placeholder="' + (mode === "broadcast" ? "输入全员广播内容（所有 Worker 下一轮可见）" : "输入实时纠偏 hint（例如：优先验证 webshell 可用性并获取 root）") + '">' + esc(steerDraft) + "</textarea>" +
              '<div class="ops"><button type="button" class="btn btn-primary" id="wb-steer-btn">注入纠偏</button><button type="button" class="btn" id="wb-bc-btn">全员广播</button><button type="button" class="btn" id="wb-st-sideq">旁路提问</button></div>' +
              (recent.length ? '<div class="wb-steer-hist"><b class="sub">最近注入记录</b>' + recent.map((h) => '<div class="wb-hint-card">' + esc(h.content) + '<div class="sub mono">' + esc(h.kind) + " · " + esc(h.actor || "") + " · " + (h.consumed ? "已采纳" : "待采纳") + " · " + esc(fmtTime(h.createTime)) + "</div></div>").join("") + "</div>" : "") +
            "</div>";
          const ta = document.getElementById("wb-steer-input");
          ta.oninput = () => { steerDraft = ta.value; };
          bodyEl.querySelectorAll("[data-st-preset]").forEach((b) => (b.onclick = () => {
            ta.value = presets[Number(b.dataset.stPreset)] || "";
            steerDraft = ta.value;
            ta.focus();
          }));
          const send = async (kind) => {
            const content = (ta.value || "").trim();
            if (!content) return toast("请输入内容", "err");
            try {
              const r = await api("/business/task/" + tid + "/" + kind, { method: "POST", body: { content } });
              closeModal();
              toast(r.msg || (kind === "steer" ? "已注入纠偏" : "已广播"));
              await load({ keepScroll: true });
            } catch (e) { toast(e.message, "err"); }
          };
          document.getElementById("wb-steer-btn").onclick = () => send("steer");
          document.getElementById("wb-bc-btn").onclick = () => send("broadcast");
          document.getElementById("wb-st-sideq").onclick = () => { closeModal(); openSideQuestionModal(); };
        } else {
          const goals = wb.goals || [];
          const openItems = (wb.intents || []).filter((i) => i.state === "open" || i.state === "pending");
          bodyEl.innerHTML =
            '<div class="form-stack">' +
              '<p class="sub">计划评审：审阅当前目标与待领取意图，按行编辑后续执行计划。仅替换 <b>open / pending</b> 待领意图，已完成、执行中或已删除意图不受影响。</p>' +
              '<div class="wb-st-snap card"><div class="card-body">' +
                '<div class="sub" style="margin-bottom:6px">任务目标</div><div class="wb-wrap-any" style="font-size:13px;margin-bottom:8px">' + esc((wb.task && (wb.task.goal || wb.task.description)) || "未填写任务目标") + "</div>" +
                '<div class="meta-row">' + (goals.length ? goals.map((g) => badge(g.title || g.goal || "目标", g.goalMet ? "st-completed" : "tier")).join("") : '<span class="hint">暂无验收目标条目</span>') + "</div>" +
              "</div></div>" +
              '<div class="wb-plan-meta-row meta-row">' + badge("待领 open/pending " + openItems.length + " 条", openItems.length ? "st-running" : "tier") + badge("引擎 " + ((wb.engine && wb.engine.running) ? (wb.engine.paused ? "已暂停" : "运行中") : "未运行/空闲"), (wb.engine && wb.engine.running) ? "st-running" : "tier") + '<span class="hint" id="wb-plan-hint">引擎运行中时后端会拒绝覆盖计划，可先用「纠偏与广播」注入方向。</span></div>' +
              '<textarea id="wb-plan-editor" rows="8" placeholder="每行一条待执行意图摘要，例如：&#10;对目标 Web 服务做目录与指纹探测&#10;验证已发现接口的越权与 SQL 注入&#10;尝试提取凭据并做内网横向">' + esc(planDraft) + "</textarea>" +
              '<div class="ops" style="flex-wrap:wrap">' +
                '<button type="button" class="btn btn-primary" id="wb-plan-approve">保存并批准启动引擎</button>' +
                '<button type="button" class="btn" id="wb-plan-save">保存计划（不启动）</button>' +
                '<button type="button" class="btn btn-sm" id="wb-plan-reset">从当前待领恢复</button>' +
                '<button type="button" class="btn btn-sm" id="wb-plan-fetch">拉取服务端快照</button>' +
              "</div>" +
            "</div>";
          const ta = document.getElementById("wb-plan-editor");
          ta.oninput = () => { planDraft = ta.value; };
          document.getElementById("wb-plan-reset").onclick = () => { planDraft = openSummaries().join("\n"); ta.value = planDraft; ta.focus(); };
          document.getElementById("wb-plan-save").onclick = () => savePlan(false).catch((e) => toast(e.message, "err"));
          document.getElementById("wb-plan-approve").onclick = () => savePlan(true).catch((e) => toast(e.message, "err"));
          document.getElementById("wb-plan-fetch").onclick = async (ev) => {
            const btn = ev.currentTarget;
            btn.disabled = true;
            const oldTxt = btn.textContent;
            btn.textContent = "拉取中…";
            try {
              const r = await Promise.race([
                api("/business/task/" + tid + "/plan-review"),
                new Promise((_, rej) => setTimeout(() => rej(new Error("拉取超时，请稍后重试（当前编辑内容已保留）")), 20000)),
              ]);
              const d = r.data || {};
              const list = (d.intents || []).filter((i) => i.state === "open" || i.state === "pending").map((i) => i.summary || "").filter(Boolean);
              planDraft = list.join("\n");
              if (ta) ta.value = planDraft;
              toast("已拉取服务端计划快照（open/pending " + list.length + " 条）");
            } catch (e) { toast(e.message, "err"); }
            finally { btn.disabled = false; btn.textContent = oldTxt; }
          };
        }
      };

      const stTabs = document.getElementById("wb-st-tabs");
      if (stTabs) stTabs.onclick = (ev) => {
        const b = ev.target.closest("[data-st-sub]");
        if (b) { activeSub = b.dataset.stSub; renderSub(); }
      };
      renderSub();
    }

    function openSideQuestionModal() {
      openModal("旁路提问（不打断主流程）",
        '<div class="form-stack"><p class="sub">侧问不会干扰当前 Worker 的执行计划，适合快速确认「当前进展 / 某端口是什么服务 / 已有哪些凭据」。</p>' +
          '<textarea id="sq-q" rows="3" placeholder="例如：现在手上有哪些已确认的凭据？"></textarea>' +
          '<button type="button" class="btn btn-primary btn-sm" id="sq-send">提问</button><div id="sq-out" class="md-body"></div></div>', true);
      noDirtyModal();
      document.getElementById("sq-send").onclick = async () => {
        const q = (document.getElementById("sq-q").value || "").trim();
        if (!q) return toast("请输入问题", "err");
        const out = document.getElementById("sq-out");
        out.innerHTML = '<div class="loading">正在思考…</div>';
        try {
          const r = await api("/business/task/" + tid + "/side-question", { method: "POST", body: { question: q } });
          out.innerHTML = '<div class="wb-side-ans">' + mdLite((r.data && r.data.answer) || "（无回复）") + "</div>";
        } catch (e) { out.innerHTML = '<div class="banner banner-warn">' + esc(e.message) + "</div>"; }
      };
    }

    // 页面离开时清理会话组件订阅；SSE 挂在 state.sseAbort 由路由 abort
    if (typeof state._wbLeaveCleanup === "function") { try { state._wbLeaveCleanup(); } catch {} }
    const onHashLeave = () => {
      if (!location.hash.startsWith("#/workbench")) {
        cleanupTab();
        window.removeEventListener("hashchange", onHashLeave);
        state._wbLeaveCleanup = null;
      }
    };
    state._wbLeaveCleanup = () => {
      cleanupTab();
      if (sseCtrl) { try { sseCtrl.abort(); } catch {} sseCtrl = null; }
      window.removeEventListener("hashchange", onHashLeave);
    };
    window.addEventListener("hashchange", onHashLeave);

    renderInitialSkeleton();
    await load({ keepScroll: false });
    const timer = setInterval(() => {
      if (!alive()) { clearInterval(timer); return; }
      if (wb) silentRefreshMeta();
    }, 8000);
    if (state.pageTimer) clearInterval(state.pageTimer);
    state.pageTimer = timer;
  };
}
