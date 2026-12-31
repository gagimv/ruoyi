// LLM 通道工作台：卡片网格 + 参考实现同款的三步新建/单页编辑抽屉 + 连通探测 + 健康徽章。
// 交互原则：
// - 抽屉表单一次性挂载完整 DOM，切步只切换 pane 显隐，输入/失焦/拉模型只更新对应局部节点，绝不重绘整个表单；
// - 因此光标焦点不丢、折叠面板不会莫名收起、点击预设不会被 blur 重绘吃掉；
// - 所有输入项均对应后端真实持久化字段（名称/模型/协议/Base URL/Key/代理/窗口K/视觉/输出上限/思考/优先级/角色/会话头/UA/状态/备注）。
// 纯原生 ES Module，依赖注入，复用 human-ui 抽屉骨架。

export function humanizeTestError(msg) {
  const m = String(msg || "");
  if (/\b401\b|\b403\b|invalid.*key|unauthorized/i.test(m))
    return "Key 无效或权限不足：确认 Key 是否复制完整、是否属于这个平台、账号是否还有额度。";
  if (/\b402\b|余额|欠费|quota|insufficient/i.test(m)) return "账户余额不足：先去厂商控制台充值或换免费通道。";
  if (/\b429\b|rate.?limit/i.test(m)) return "被限流：Key 有效但请求过快或额度受限，稍后重试。";
  if (/model/i.test(m) && /not.*(exist|found)|invalid.*model|unknown.*model/i.test(m))
    return "模型名不存在：从模型列表选择或核对厂商文档的模型 ID。";
  if (/\b404\b|\b405\b|not found/i.test(m))
    return "端点路径或协议不匹配：确认 Base URL（一般以 /v1 结尾）与厂商协议是否一致——Anthropic 协议网关要选对应预设。";
  if (/timeout|deadline|refused|dns|no such host|connect/i.test(m))
    return "网络不通：检查代理设置与本机出网；域名拼写是否正确。";
  return m || "未知错误。";
}

export const UA_PRESETS = [
  { value: "", label: "不覆盖（默认 UA）", ua: "" },
  { value: "claude-code", label: "Claude Code · CLI", ua: "claude-cli/2.1.63 (external, cli)" },
  { value: "codex-win", label: "Codex CLI · Windows", ua: "codex_cli_rs/0.144.6 (Windows 11 24H2; x86_64) vscode/1.105.1" },
  { value: "codex-mac", label: "Codex CLI · macOS", ua: "codex_cli_rs/0.144.6 (Mac OS 15.6.1; arm64) ghostty/1.3.0" },
  { value: "gemini-cli", label: "Gemini CLI", ua: "GeminiCLI/0.46.0/gemini-3-pro-preview (linux; x64; cli)" },
  { value: "opencode", label: "OpenCode", ua: "opencode/1.18.29 ai-sdk/openai-compatible/2.0.41 runtime/bun/1.3.15" },
  { value: "chrome-win", label: "Chrome · Windows", ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" },
  { value: "chrome-mac", label: "Chrome · macOS", ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" },
  { value: "edge-win", label: "Edge · Windows", ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0" },
];

const FALLBACK_PRESETS = [
  { id: "openai", name: "OpenAI", category: "official", format: "openai", base_url: "https://api.openai.com/v1", models: [{ id: "gpt-4o-mini", context_k: 128 }, { id: "gpt-4o", context_k: 128 }], note: "官方 OpenAI 兼容接口" },
  { id: "anthropic", name: "Anthropic Claude", category: "official", format: "anthropic", base_url: "https://api.anthropic.com", models: [{ id: "claude-sonnet-4-5", context_k: 200 }], note: "Anthropic Messages 原生协议" },
  { id: "deepseek", name: "DeepSeek", category: "official", format: "openai", base_url: "https://api.deepseek.com/v1", models: [{ id: "deepseek-chat", context_k: 64 }, { id: "deepseek-reasoner", context_k: 64 }], note: "DeepSeek 官方开放平台" },
  { id: "custom-relay", name: "自定义中转站", category: "custom", format: "openai", base_url: "", models: [], note: "手动填写任意 OpenAI 兼容中转地址与 Key" },
];

export function visionConclusionText(vision, visionSource) {
  const label = { profile: "用户指定", probe: "已探测", preset: "厂商预设", name: "模型名推断", default: "默认" }[visionSource] || visionSource || "默认";
  return vision ? `支持图片输入（${label}）` : `仅文本，不发图片（${label}）`;
}

export function registerLlmViews(ctx) {
  const {
    $, api, esc, toast, badge, dataTable, state,
    humanUI, fmtTime, openModal, closeModal,
  } = ctx;

  const FORMAT_LABEL = { anthropic: "Anthropic 协议", openai: "OpenAI 协议", "openai-responses": "Responses 协议" };
  const FORMAT_SHORT = { anthropic: "Anthropic 协议", openai: "OpenAI 协议", "openai-responses": "Responses 协议" };
  const FORMAT_BADGE = { anthropic: "ANTHROPIC", openai: "OPENAI", "openai-responses": "RESPONSES" };
  const CATEGORY_LABEL = { official: "官方", aggregate: "聚合", relay: "中转", local: "本地", custom: "自定义", free: "免费" };
  const ROLE_OPTIONS = [
    ["", "通用（按全局默认路由）"],
    ["planner", "planner（规划）"],
    ["worker", "worker（执行）"],
    ["mainagent", "mainagent（主智能体）"],
    ["judge", "judge（裁判）"],
    ["reporter", "reporter（报告）"],
    ["vision", "vision（视觉）"],
  ];

  function healthOf(p, member) {
    if (!p.apiKeyHint) return { label: "未配置 Key", tone: "muted", hint: "未填 API Key，无法调用" };
    if (member && member.state === "tripped") return { label: "已熔断", tone: "danger", hint: member.lastError || member.last_error || "" };
    if (member && member.state === "degraded") return { label: "异常 · 失败 " + (member.fails || 1) + " 次", tone: "warn", hint: member.lastError || member.last_error || "" };
    return { label: "正常", tone: "ok", hint: "" };
  }

  async function loadAll() {
    const [pool, profs] = await Promise.all([
      api("/business/llm/pool/status").catch(() => ({ data: {} })),
      api("/business/llm/profile/list").catch(() => ({ data: [] })),
    ]);
    const d = (pool && pool.data) || {};
    const plist = Array.isArray(profs && profs.data) ? profs.data : [];
    const memberMap = new Map();
    for (const m of d.profiles || []) memberMap.set(String(m.profileId), m);
    return { d, plist, memberMap };
  }

  /* ==================== 新建 / 编辑抽屉 ==================== */

  function mergePresetList(remote) {
    const list = Array.isArray(remote) && remote.length ? remote.slice() : [];
    for (const fb of FALLBACK_PRESETS) {
      if (!list.some((p) => p.id === fb.id)) list.push(fb);
    }
    return list;
  }

  async function openEditor(profile, onSaved) {
    const isNew = !profile;
    let presets = isNew ? mergePresetList(null) : [];
    let presetsLoading = isNew;

    const contextWindowInit = profile
      ? String(profile.contextWindow != null && profile.contextWindow > 0 ? profile.contextWindow : 0)
      : "0";
    const f = {
      step: 1,
      presetId: profile?.presetId || "",
      presetIdStore: profile?.presetId || "",
      presetCategory: "all",
      modelList: [],
      modelsSource: "",
      cwTouched: false,
      vision: !!profile?.vision,
      visionSource: profile?.visionSource || "",
      urlHint: null,
      testing: false,
      saving: false,
      modelNameAuto: "",
    };
    const activePreset = () => presets.find((p) => p.id === f.presetId);
    let initialSignature = "";

    const fld = (id, label, control, hint = "", req = false) =>
      `<div class="hu-field"><label class="hu-label" for="${id}">${esc(label)}${req ? '<span class="hu-req"> *</span>' : ""}</label>${control}${hint ? `<span class="hu-hint" id="${id}-hint">${hint}</span>` : ""}</div>`;

    const keyInputHtml = (value, placeholder) =>
      '<div class="hu-input-wrap llm-key-wrap"><input id="f-key" class="hu-input mono" type="password" autocomplete="off" value="' + esc(value || "") + '" placeholder="' + esc(placeholder || "") + '"/>' +
      '<button type="button" class="hu-eye" id="f-key-eye" title="显示/隐藏 Key" aria-label="显示或隐藏 Key">👁</button></div>';

    const modelComboHtml = () =>
      '<div class="llm-model-row"><input id="f-model" class="hu-input mono" placeholder="从列表选择或手填模型 ID" value="' + esc(profile?.model || "") + '" autocomplete="off"/>' +
      '<button type="button" class="btn btn-sm llm-fetch-btn" id="llm-load-models" title="在线拉取可用模型；失败时回退厂商预置清单">↻ 拉取模型</button></div>' +
      '<div id="llm-model-err" class="llm-inline-err" style="display:none"></div>' +
      '<div id="llm-models-box" class="llm-models-box" style="display:none"></div>';

    const visionHtml = () =>
      fld("f-vision", "视觉（图片输入）",
        '<select class="hu-input" id="f-vision">' +
        '<option value=""' + (!profile?.visionMode ? " selected" : "") + '>自动（按模型推断）</option>' +
        '<option value="on"' + (profile?.visionMode === "on" ? " selected" : "") + '>支持图片输入</option>' +
        '<option value="off"' + (profile?.visionMode === "off" ? " selected" : "") + '>仅文本（不发图片）</option>' +
        "</select>",
        '<span id="llm-vision-hint-text">' + esc(visionConclusionText(f.vision, f.visionSource)) + "</span>");

    const advInnerHtml = () =>
      '<div class="hu-grid-2">' +
        fld("f-thinking", "思考开关（thinking.type）",
          '<select class="hu-input" id="f-thinking">' +
          '<option value="">不发送（默认）</option><option value="disabled"' + (profile?.thinkingType === "disabled" ? " selected" : "") + '>关闭</option><option value="enabled"' + (profile?.thinkingType === "enabled" ? " selected" : "") + '>开启</option></select>') +
        fld("f-effort", "思考强度（reasoning_effort）",
          '<select class="hu-input" id="f-effort">' +
          '<option value="">不发送（默认）</option>' +
          ["low", "medium", "high", "xhigh", "max"].map((x) => `<option value="${x}"${(profile?.reasoningEffort || "") === x ? " selected" : ""}>${x}</option>`).join("") +
          "</select>") +
      "</div>" +
      '<div class="hu-grid-2">' +
        fld("f-maxtokens", "单次回复输出上限（0=不发送）", '<input class="hu-input" id="f-maxtokens" inputmode="numeric" value="' + esc(profile?.maxTokens || "") + '"/>') +
        fld("f-mtf", "输出上限字段名（仅 OpenAI）",
          '<select class="hu-input" id="f-mtf">' +
          '<option value="">max_tokens（默认）</option><option value="max_completion_tokens"' + (profile?.maxTokensField === "max_completion_tokens" ? " selected" : "") + '>max_completion_tokens</option></select>',
          "OpenAI 推理模型（o 系列 / GPT-5）通常需 max_completion_tokens") +
      "</div>" +
      '<div class="hu-grid-2">' +
        fld("f-priority", "轮询优先级（数字越大越先）", '<input class="hu-input" id="f-priority" inputmode="numeric" value="' + esc(profile?.priority || 0) + '"/>', "激活配置恒为第 1 顺位，与本值无关") +
        fld("f-role", "角色路由（role）",
          '<select class="hu-input" id="f-role">' +
          ROLE_OPTIONS.map(([v, l]) => `<option value="${v}"${(profile?.role || "") === v ? " selected" : ""}>${esc(l)}</option>`).join("") +
          "</select>") +
      "</div>" +
      fld("f-session-header", "自定义会话头（可选）", '<input class="hu-input mono" id="f-session-header" value="' + esc(profile?.sessionHeaderKey || "") + '" placeholder="如 x-session-id（留空=不发送）"/>', "填写后每次请求带该 HTTP 头，头值为当前会话 session id") +
      fld("f-ua-preset", "LLM 请求 User-Agent（可选）",
        '<select class="hu-input" id="f-ua-preset">' +
        UA_PRESETS.map((u) => `<option value="${esc(u.value)}">${esc(u.label)}</option>`).join("") +
        '<option value="custom" selected>自定义 / 当前值</option>' +
        "</select>" +
        '<input class="hu-input mono" id="f-ua" style="margin-top:6px" value="' + esc(profile?.userAgent || "") + '" placeholder="留空使用平台默认 UA"/>') +
      '<div class="hu-grid-2">' +
        fld("f-status", "状态",
          '<select class="hu-input" id="f-status"><option value="0"' + ((profile?.status || "0") === "0" ? " selected" : "") + '>正常</option><option value="1"' + (profile?.status === "1" ? " selected" : "") + '>停用</option></select>') +
        '<div class="hu-field"><label class="hu-label">历史思考处理</label><label class="llm-check-line"><input type="checkbox" id="f-strip-think"' + (profile?.stripHistoryThinking ? " checked" : "") + '/><span>发送前剥离历史 thinking 内容</span></label></div>' +
      "</div>" +
      fld("f-remark", "备注", '<input class="hu-input" id="f-remark" value="' + esc(profile?.remark || "") + '" placeholder="选填，例如：主力 / 免费池 / 备用通道"/>');

    const foldHtml = (id, summaryText, inner, open = false) =>
      `<details class="llm-ed-fold" id="${id}"${open ? " open" : ""}><summary>${esc(summaryText)}</summary><div class="llm-ed-fold-body">${inner}</div></details>`;

    const nameFieldHtml = (placeholder) =>
      fld("f-name", "名称", '<input class="hu-input" id="f-name" placeholder="' + esc(placeholder || "例如：OpenAI 生产 / DeepSeek 主力") + '" value="' + esc(profile?.profileName || "") + '" autocomplete="off"/>', "", true);

    function renderNewStep1Html() {
      const categories = [];
      for (const p of presets) if (!categories.includes(p.category)) categories.push(p.category);
      const chips = [{ value: "all", label: `全部（${presets.length}）` }].concat(
        categories.map((c) => ({ value: c, label: CATEGORY_LABEL[c] || c })),
      );
      const cards = presets.map((p) => {
        const m0 = (p.models || [])[0];
        const cw = (m0 && m0.context_k) || p.context_window_k || 0;
        const searchBlob = `${p.name} ${p.base_url || ""} ${p.id} ${p.note || ""}`.toLowerCase();
        return `<button type="button" class="llm-preset-card" data-pid="${esc(p.id)}" data-cat="${esc(p.category || "custom")}" data-search="${esc(searchBlob)}">` +
          `<div class="llm-pc-head"><span class="llm-dot llm-dot-${esc(p.category || "custom")}"></span><span class="llm-pc-name">${esc(p.name)}</span><span class="llm-pc-fmt">${esc(FORMAT_SHORT[p.format] || p.format)}</span><span class="llm-pc-check">✓</span></div>` +
          (p.base_url ? `<div class="llm-pc-url">${esc(p.base_url)}</div>` : "") +
          `<div class="llm-pc-note">${esc(p.note || "")}</div>` +
          `<div class="llm-pc-meta">${(p.models || []).length} 个常用模型${cw ? ` · ${cw}K 窗口` : ""}</div>` +
          "</button>";
      }).join("");
      return (
        (presetsLoading ? '<div class="fp-muted" style="margin-bottom:8px;font-size:12px">已内置常用预设可直接选用，完整厂商预设库后台同步中…</div>' : '') +
        '<div class="llm-cat-chips">' +
        chips.map((c, i) => `<button type="button" class="llm-cat-chip${i === 0 ? " active" : ""}" data-cat-chip="${esc(c.value)}">${esc(c.label)}</button>`).join("") +
        "</div>" +
        '<input class="hu-input llm-preset-search" id="hu-preset-search" placeholder="搜索厂商名称或域名…" autocomplete="off"/>' +
        '<div class="llm-preset-grid">' + cards + '<div class="llm-preset-empty" id="llm-preset-empty" style="display:none">没有匹配的预设；可下拉到底部选择「自定义中转站」手动填写。</div></div>'
      );
    }

    function renderStep2Html() {
      const ap = activePreset();
      return (
        '<div class="llm-sel-bar" id="llm-preset-summary"><span class="fp-muted">未选择预设（手动填写）</span></div>' +
        nameFieldHtml() +
        fld("f-key", "API Key", keyInputHtml("", "粘贴厂商控制台的 Key"), '<span id="llm-key-note">API Key 走 Authorization: Bearer 头（Anthropic 协议走 x-api-key）</span>', true) +
        fld("f-base", "Base URL", '<input class="hu-input mono" id="f-base" placeholder="https://api.openai.com/v1（以厂商文档为准）" autocomplete="off"/>',
          '<span id="llm-base-note">以厂商文档为准；失焦自动补全确定性格式</span>') +
        '<div id="llm-url-hint" class="llm-url-hint"></div>' +
        '<input type="hidden" id="f-format" value="' + esc(ap?.format || "openai") + '"/>' +
        fld("f-proxy", "代理（可选）", '<input class="hu-input mono" id="f-proxy" placeholder="socks5://user:pass@127.0.0.1:1080 · http://127.0.0.1:8080" autocomplete="off"/>',
          "仅 LLM 出站请求走此代理，支持 http/https/socks5，可带账号密码；留空表示直连")
      );
    }

    function renderStep3Html() {
      return (
        fld("f-model", "模型", modelComboHtml(), "", true) +
        fld("f-cw", "上下文窗口（K tokens，可选）", '<input class="hu-input" id="f-cw" inputmode="numeric" placeholder="如 200 / 128" autocomplete="off"/>',
          '<span id="llm-cw-hint-text">自动识别模型窗口，可手动覆盖</span>') +
        visionHtml() +
        '<div id="llm-probe-out" class="llm-probe-out"></div>' +
        foldHtml("llm-adv-fold", "高级设置（思考参数 / 输出上限 / 轮询优先级 / 角色 / UA…）", advInnerHtml(), false)
      );
    }

    function renderEditHtml() {
      return (
        nameFieldHtml() +
        fld("f-model", "模型", modelComboHtml(), "", true) +
        fld("f-cw", "上下文窗口（K tokens，可选）", '<input class="hu-input" id="f-cw" inputmode="numeric" placeholder="如 200 / 128" value="' + esc(contextWindowInit === "0" ? "" : contextWindowInit) + '" autocomplete="off"/>',
          '<span id="llm-cw-hint-text">自动识别模型窗口，可手动覆盖</span>') +
        visionHtml() +
        fld("f-base", "Base URL", '<input class="hu-input mono" id="f-base" placeholder="https://api.openai.com/v1" value="' + esc(profile?.baseUrl || "") + '" autocomplete="off"/>',
          '<span id="llm-base-note">以厂商文档为准；失焦自动补全</span>') +
        '<div id="llm-url-hint" class="llm-url-hint"></div>' +
        fld("f-format", "协议",
          '<select class="hu-input" id="f-format">' +
          ["openai", "anthropic", "openai-responses"].map((x) => `<option value="${x}"${(profile?.format || "openai") === x ? " selected" : ""}>${FORMAT_LABEL[x]}</option>`).join("") +
          "</select>") +
        fld("f-key", "API Key", keyInputHtml("", profile?.apiKeyHint ? `已存 Key（${profile.apiKeyHint}），留空保持不变` : "粘贴 Key"),
          "留空 = 保持已保存的 Key 不变；填写新 Key 后保存即覆盖") +
        fld("f-proxy", "代理（可选）", '<input class="hu-input mono" id="f-proxy" value="' + esc(profile?.proxy || "") + '" placeholder="socks5://user:pass@127.0.0.1:1080 · http://127.0.0.1:8080"/>',
          "仅 LLM 出站请求走此代理，留空直连") +
        '<div id="llm-probe-out" class="llm-probe-out"></div>' +
        foldHtml("llm-adv-fold", "高级设置（思考参数 / 输出上限 / 轮询优先级 / 角色 / UA…）", advInnerHtml(), false)
      );
    }

    const stepIndicatorHtml = () =>
      '<div class="llm-steps" id="llm-steps">' +
      ["选厂商", "填凭据", "选模型"].map((label, i) => {
        const n = i + 1;
        return (i > 0 ? '<span class="llm-step-line"></span>' : "") +
          `<span class="llm-step" data-step-ind="${n}"><span class="llm-step-dot">${n}</span><span class="llm-step-label">${label}</span></span>`;
      }).join("") +
      "</div>";

    humanUI.openSheet({
      title: isNew ? "新建模型配置" : `编辑：${profile.profileName}`,
      description: isNew
        ? "三步完成：选厂商 → 粘 Key → 选模型。保存后自动验证连通性。"
        : "修改后点击保存；激活配置保存后对全部 Agent 立即生效。",
      width: "min(576px, 96vw)",
      render: () => {
        if (isNew) {
          return stepIndicatorHtml() +
            '<div data-llm-pane="1">' + renderNewStep1Html() + "</div>" +
            '<div data-llm-pane="2" style="display:none">' + renderStep2Html() + "</div>" +
            '<div data-llm-pane="3" style="display:none">' + renderStep3Html() + "</div>";
        }
        return renderEditHtml();
      },
      footer: () => footerHtml(1),
      dirty: () => formSignature() !== initialSignature,
    });

    const maskEl = $("#hu-sheet-mask");
    const sheetEl = maskEl ? maskEl.querySelector(".hu-sheet") : null;
    if (sheetEl) sheetEl.classList.add("llm-ed-sheet");
    const titleEl = sheetEl ? sheetEl.querySelector(".hu-sheet-title") : null;
    if (titleEl && !isNew && profile?.isDefault) {
      titleEl.insertAdjacentHTML("beforeend", ' <span class="llm-active-tag">激活中</span>');
    }

    function readVal(id) { const e = document.getElementById(id); return e ? e.value : ""; }

    function formSignature() {
      const ids = ["f-name", "f-model", "f-base", "f-format", "f-proxy", "f-key", "f-cw", "f-vision", "f-maxtokens", "f-mtf", "f-thinking", "f-effort", "f-priority", "f-role", "f-session-header", "f-ua", "f-status", "f-remark"];
      const vals = ids.map((id) => { const e = document.getElementById(id); return e ? e.value : ""; });
      const strip = document.getElementById("f-strip-think");
      vals.push(strip ? String(strip.checked) : "");
      return JSON.stringify(vals);
    }

    initialSignature = formSignature();

    function footerHtml(step) {
      if (isNew) {
        if (step === 1) {
          return '<div class="llm-foot-right"><button type="button" class="btn btn-primary btn-sm" data-llm-foot="next">下一步 →</button></div>';
        }
        if (step === 2) {
          return '<button type="button" class="btn btn-sm" data-llm-foot="prev">← 上一步</button>' +
            '<div class="llm-foot-right"><button type="button" class="btn btn-primary btn-sm" data-llm-foot="next">下一步 →</button></div>';
        }
        return '<button type="button" class="btn btn-sm" data-llm-foot="prev">← 上一步</button>' +
          '<button type="button" class="btn btn-sm" data-llm-foot="test" id="llm-test-btn">测试连接</button>' +
          '<div class="llm-foot-right">' +
          '<button type="button" class="btn btn-sm" data-llm-foot="saveonly">仅保存</button>' +
          '<button type="button" class="btn btn-primary btn-sm" data-llm-foot="saveact">⚡ 保存并激活</button>' +
          "</div>";
      }
      return '<button type="button" class="btn btn-sm" data-llm-foot="test" id="llm-test-btn">测试连接</button>' +
        '<div class="llm-foot-right"><button type="button" class="btn btn-primary btn-sm" data-llm-foot="saveedit" id="llm-save-btn">保存</button></div>';
    }

    function refreshFooter() {
      const foot = $("#hu-sheet-foot");
      if (foot) foot.innerHTML = footerHtml(isNew ? f.step : 0);
    }

    function refreshStepsIndicator() {
      document.querySelectorAll("[data-step-ind]").forEach((el) => {
        const n = Number(el.getAttribute("data-step-ind"));
        el.classList.toggle("done", f.step > n);
        el.classList.toggle("active", f.step === n);
        const dot = el.querySelector(".llm-step-dot");
        if (dot) dot.textContent = f.step > n ? "✓" : String(n);
      });
      document.querySelectorAll("#llm-steps .llm-step-line").forEach((ln, idx) => ln.classList.toggle("done", f.step > idx + 1));
      document.querySelectorAll("[data-llm-pane]").forEach((p) => {
        p.style.display = Number(p.getAttribute("data-llm-pane")) === f.step ? "" : "none";
      });
      refreshFooter();
    }

    function goStep(n) {
      f.step = Math.min(3, Math.max(1, n));
      refreshStepsIndicator();
      if (f.step === 2 && f.presetId) updatePresetSummary();
      const focusTarget = f.step === 2 ? $("#f-name") : f.step === 3 ? $("#f-model") : $("#hu-preset-search");
      if (focusTarget) setTimeout(() => focusTarget.focus(), 20);
    }

    function applyPresetFilter() {
      const search = ($("#hu-preset-search")?.value || "").trim().toLowerCase();
      let shown = 0;
      document.querySelectorAll(".llm-preset-card").forEach((c) => {
        const catOk = f.presetCategory === "all" || c.getAttribute("data-cat") === f.presetCategory;
        const qOk = !search || (c.getAttribute("data-search") || "").includes(search);
        const ok = catOk && qOk;
        c.style.display = ok ? "" : "none";
        if (ok) shown++;
      });
      const empty = $("#llm-preset-empty");
      if (empty) empty.style.display = shown === 0 ? "" : "none";
    }

    function updateVisionHint() {
      const h = $("#llm-vision-hint-text");
      if (h) h.textContent = visionConclusionText(f.vision, f.visionSource);
    }

    function updateMtfState() {
      const fmtEl = $("#f-format");
      const fmt = fmtEl ? fmtEl.value : "openai";
      const mtf = $("#f-mtf");
      if (mtf) mtf.disabled = fmt !== "openai";
    }

    function updatePresetSummary() {
      const ap = activePreset();
      const box = $("#llm-preset-summary");
      if (!box || !ap) return;
      box.innerHTML = `<b>${esc(ap.name)}</b> <span class="fp-muted">${esc(FORMAT_SHORT[ap.format] || ap.format)}</span> <button type="button" class="fp-link llm-change-btn" id="llm-change-preset">更换</button>` +
        (ap.auth_note ? `<div class="fp-muted" style="margin-top:4px;font-size:12px">${esc(ap.auth_note)}</div>` : "");
      const btn = $("#llm-change-preset");
      if (btn) btn.onclick = () => goStep(1);
    }

    function markPresetSelected() {
      document.querySelectorAll(".llm-preset-card").forEach((c) => {
        c.classList.toggle("selected", c.getAttribute("data-pid") === f.presetId);
      });
    }

    function pickPreset(p) {
      if (!p) return;
      f.presetId = p.id;
      f.presetIdStore = p.id;
      markPresetSelected();
      const setV = (id, v) => { const e = document.getElementById(id); if (e && v !== undefined && v !== null) e.value = String(v); };
      const nameEl = $("#f-name");
      if (nameEl) {
        const cur = nameEl.value.trim();
        if (!cur || cur === f.modelNameAuto) {
          nameEl.value = p.name;
          f.modelNameAuto = p.name;
        }
      }
      setV("f-base", p.base_url || "");
      setV("f-proxy", p.proxy || "");
      if (p.max_tokens) setV("f-maxtokens", p.max_tokens);
      setV("f-mtf", p.max_tokens_field || "");
      setV("f-thinking", p.thinking_type || "");
      setV("f-effort", p.reasoning_effort || "");
      setV("f-ua", p.user_agent || "");
      setV("f-session-header", p.session_header_key || "");
      const strip = document.getElementById("f-strip-think");
      if (strip) strip.checked = !!p.strip_history_thinking;
      if (p.context_window_k) setV("f-cw", p.context_window_k);
      setV("f-format", p.format || "openai");
      updateMtfState();
      f.modelList = [];
      f.modelsSource = "";
      const mbox = $("#llm-models-box");
      if (mbox) mbox.style.display = "none";
      const merr = $("#llm-model-err");
      if (merr) merr.style.display = "none";
      updatePresetSummary();
    }

    async function loadModels() {
      const btn = $("#llm-load-models");
      if (btn && btn.disabled) return;
      const format = readVal("f-format") || "openai";
      const baseUrl = readVal("f-base");
      const apiKey = readVal("f-key");
      if (btn) { btn.disabled = true; btn.textContent = "拉取中…"; }
      const merr = $("#llm-model-err");
      if (merr) merr.style.display = "none";
      try {
        const r = await api("/business/llm/models", {
          method: "POST",
          body: {
            format,
            baseUrl,
            apiKey,
            presetId: f.presetIdStore || "",
            proxy: readVal("f-proxy"),
            userAgent: readVal("f-ua"),
            sessionHeaderKey: readVal("f-session-header"),
            profileId: isNew ? 0 : (profile?.profileId || 0),
          },
        });
        const d = r.data || {};
        const models = Array.isArray(d.models) ? d.models : [];
        f.modelsSource = d.source || (models.length ? "fetched" : "");
        f.modelList = models;
        renderModelChips(models);
        if (!models.length && merr) {
          merr.textContent = d.error || "未获取到模型，可直接手填模型 ID";
          merr.style.display = "";
        } else if (models.length) {
          toast(d.source === "preset" ? (d.note || `已显示 ${models.length} 个厂商预置模型`) : `已拉取 ${models.length} 个可用模型`);
        }
      } catch (e) {
        if (merr) { merr.textContent = "拉取模型失败：" + e.message; merr.style.display = ""; }
        toast("拉取模型失败：" + e.message, "err");
      } finally {
        const b2 = $("#llm-load-models");
        if (b2) {
          b2.disabled = false;
          b2.textContent = f.modelsSource === "preset" ? "↻ 预置列表" : "↻ 拉取模型";
        }
      }
    }

    function renderModelChips(models) {
      const box = $("#llm-models-box");
      if (!box) return;
      if (!models || !models.length) { box.style.display = "none"; box.innerHTML = ""; return; }
      box.style.display = "";
      box.innerHTML =
        '<div class="llm-models-cap">' + (f.modelsSource === "preset" ? "厂商预置模型（点击填入，可继续输入筛选）" : "已拉取模型（点击填入，输入可实时筛选）") + "</div>" +
        '<div class="llm-models-scroll">' +
        models.map((m) => `<button type="button" class="llm-model-chip" data-mchip="${esc(m)}">${esc(m)}</button>`).join("") +
        "</div>";
      box.querySelectorAll("[data-mchip]").forEach((c) => {
        c.onclick = (ev) => {
          ev.preventDefault();
          const m = c.getAttribute("data-mchip") || "";
          const mi = $("#f-model");
          if (mi) mi.value = m;
          inferMeta(m);
          box.style.display = "none";
        };
      });
    }

    function filterModelChips() {
      const box = $("#llm-models-box");
      if (!box || !box.querySelectorAll("[data-mchip]").length) return;
      const q = ($("#f-model")?.value || "").trim().toLowerCase();
      let visible = 0;
      box.querySelectorAll("[data-mchip]").forEach((c) => {
        const ok = !q || (c.getAttribute("data-mchip") || "").toLowerCase().includes(q);
        c.style.display = ok ? "" : "none";
        if (ok) visible++;
      });
      box.style.display = visible > 0 ? "" : "none";
    }

    let metaSeq = 0;
    async function inferMeta(model) {
      const m = String(model || "").trim();
      if (!m) return;
      const seq = ++metaSeq;
      const format = readVal("f-format") || "openai";
      try {
        const r = await api(`/business/llm/model-meta?model=${encodeURIComponent(m)}&format=${encodeURIComponent(format)}`);
        if (seq !== metaSeq) return;
        const md = r.data || {};
        if (md.context_k) {
          const cwEl = document.getElementById("f-cw");
          if (cwEl && (!cwEl.value || !f.cwTouched)) cwEl.value = String(md.context_k);
        }
        const mt = document.getElementById("f-maxtokens");
        if (mt && (!mt.value || mt.value === "0") && md.max_tokens) mt.value = String(md.max_tokens);
        if (md.max_tokens_field) setVIfEmpty("f-mtf", md.max_tokens_field);
        if (md.thinking_type) setVIfEmpty("f-thinking", md.thinking_type);
        if (md.reasoning_effort) setVIfEmpty("f-effort", md.reasoning_effort);
        if (md.vision !== undefined) {
          f.vision = !!md.vision;
          f.visionSource = md.vision_source || "name";
          updateVisionHint();
        }
        const hint = $("#llm-cw-hint-text");
        const cwVal = Number(readVal("f-cw")) || 0;
        if (hint) {
          hint.textContent = f.cwTouched && cwVal > 0
            ? "手动填写的窗口值。"
            : cwVal > 0
              ? `自动识别：约 ${cwVal}K tokens，可手动覆盖。`
              : "未识别该模型的窗口：留空按默认处理，建议填入精确值。";
        }
      } catch { /* 元数据推断失败不影响手填 */ }
    }

    function setVIfEmpty(id, val) {
      const e = document.getElementById(id);
      if (e && (!e.value || e.value === "0")) e.value = String(val);
    }

    async function urlBlur() {
      const baseEl = $("#f-base");
      if (!baseEl) return;
      const raw = baseEl.value.trim();
      const hintBox = $("#llm-url-hint");
      if (!raw) { if (hintBox) hintBox.innerHTML = ""; return; }
      try {
        const r = await api("/business/llm/url-hint", {
          method: "POST",
          body: { format: readVal("f-format"), baseUrl: raw, model: readVal("f-model") },
        });
        const h = r.data || {};
        f.urlHint = h;
        if (baseEl.value.trim() !== raw) return;
        if (h.confident && h.normalized && h.normalized !== raw) {
          baseEl.value = h.normalized;
          toast("已自动补全 Base URL：" + h.normalized);
        }
        if (hintBox) {
          let hHtml = h.note ? `<div class="fp-muted">${esc(h.note)}</div>` : "";
          if (h.suggested_format && h.suggested_format !== (readVal("f-format") || "openai")) {
            hHtml += `<div class="llm-fmt-suggest">建议改用 ${esc(FORMAT_LABEL[h.suggested_format] || h.suggested_format)}` +
              (h.protocol_reason ? `（${esc(h.protocol_reason)}）` : "") +
              ' <button type="button" class="fp-link" id="llm-apply-fmt">应用建议</button></div>';
          }
          hintBox.innerHTML = hHtml;
          const applyBtn = $("#llm-apply-fmt");
          if (applyBtn) applyBtn.onclick = (ev) => {
            ev.preventDefault();
            const fmtEl = $("#f-format");
            if (fmtEl && h.suggested_format) fmtEl.value = h.suggested_format;
            if (h.suggested_base_url && baseEl) baseEl.value = h.suggested_base_url;
            f.urlHint = null;
            updateMtfState();
            hintBox.innerHTML = "";
            toast("已应用协议与地址建议（尚未保存）");
          };
        }
      } catch { /* 失焦提示失败不影响手填 */ }
    }

    function renderProbeResult(res, errorText) {
      const box = $("#llm-probe-out");
      if (!box) return;
      if (errorText) {
        box.innerHTML = `<div class="llm-probe-banner fail"><b>连接失败</b><div>${esc(errorText)}</div></div>`;
        return;
      }
      if (!res) { box.innerHTML = ""; return; }
      if (res.ok) {
        const best = res.best || {};
        const reply = best.reply ? `<div class="llm-probe-reply">模型回复：${esc(String(best.reply).slice(0, 200))}</div>` : "";
        box.innerHTML = `<div class="llm-probe-banner ok"><b>✓ 连接成功${best.latency_ms ? " · " + Number(best.latency_ms) + "ms" : ""}</b>${reply}</div>`;
      } else {
        const attempts = Array.isArray(res.attempts) ? res.attempts : [];
        const failRows = attempts.slice(0, 6).map((a) =>
          `<div class="llm-attempt"><code>${esc(a.provider || "")} ${esc(a.base_url || "")}</code> · ${esc(a.stage || "chat")} · ${a.ok ? "ok" : esc(humanizeTestError(a.error || a.error_class || "失败"))}</div>`
        ).join("");
        const firstErr = res.error_human || (attempts.find((a) => !a.ok)?.error) || "未找到可用组合";
        box.innerHTML = `<div class="llm-probe-banner fail"><b>连接失败</b><div>${esc(humanizeTestError(firstErr))}</div>` +
          (failRows ? `<details class="llm-att-fold"><summary>查看各候选组合详情（${attempts.length}）</summary>${failRows}</details>` : "") + "</div>";
      }
    }

    async function probe() {
      if (f.testing) return;
      const model = readVal("f-model").trim();
      if (!model) {
        toast("先填写模型名再测试", "err");
        if (isNew && f.step !== 3) goStep(3);
        $("#f-model")?.focus();
        return;
      }
      f.testing = true;
      const btn = $("#llm-test-btn");
      if (btn) { btn.disabled = true; btn.textContent = "测试中…"; }
      const box = $("#llm-probe-out");
      if (box) box.innerHTML = '<div class="llm-probe-banner testing">正在探测协议与端点并发起真实推理…</div>';
      try {
        const r = await api("/business/llm/probe", {
          method: "POST",
          body: {
            format: readVal("f-format"), baseUrl: readVal("f-base"), apiKey: readVal("f-key"), model,
            proxy: readVal("f-proxy"), userAgent: readVal("f-ua"),
            sessionHeaderKey: readVal("f-session-header"),
            stripHistoryThinking: !!document.getElementById("f-strip-think")?.checked,
            profileId: isNew ? 0 : (profile?.profileId || 0),
          },
        });
        const res = r.data || {};
        if (res.ok && res.suggestion) {
          const s = res.suggestion;
          const fmtEl = document.getElementById("f-format");
          const baseEl = document.getElementById("f-base");
          if (fmtEl && s.provider) { fmtEl.value = s.provider; }
          if (baseEl && s.base_url) { baseEl.value = s.base_url; }
          updateMtfState();
          renderProbeResult(res);
          toast("连接成功 · 已按探测结果自动补全可用协议与地址");
        } else {
          renderProbeResult(res);
          if (!res.ok) toast("连接探测未通过，请查看抽屉内详情", "err");
          else toast("连接测试通过");
        }
      } catch (e) {
        renderProbeResult(null, humanizeTestError(e.message));
        toast("测试出错：" + humanizeTestError(e.message), "err");
      } finally {
        f.testing = false;
        const b2 = $("#llm-test-btn");
        if (b2) { b2.disabled = false; b2.textContent = "测试连接"; }
      }
    }

    function buildBody(andActivate) {
      const fmt = readVal("f-format") || "openai";
      const visionMode = readVal("f-vision");
      return {
        ...(isNew ? {} : { profileId: profile.profileId }),
        profileName: readVal("f-name").trim(),
        model: readVal("f-model").trim(),
        baseUrl: readVal("f-base").trim(),
        apiKey: readVal("f-key"),
        status: readVal("f-status") || "0",
        isDefault: !isNew ? !!profile.isDefault : !!andActivate,
        remark: readVal("f-remark").trim(),
        format: fmt,
        presetId: f.presetIdStore || "",
        proxy: readVal("f-proxy").trim(),
        maxTokens: Number(readVal("f-maxtokens")) || 0,
        maxTokensField: fmt === "openai" ? readVal("f-mtf") : "",
        thinkingType: readVal("f-thinking"),
        reasoningEffort: readVal("f-effort"),
        sessionHeaderKey: readVal("f-session-header").trim(),
        userAgent: readVal("f-ua").trim(),
        stripHistoryThinking: !!document.getElementById("f-strip-think")?.checked,
        visionMode,
        vision: visionMode === "on" ? true : visionMode === "off" ? false : f.vision,
        visionSource: visionMode ? "profile" : (f.visionSource || "default"),
        role: readVal("f-role"),
        priority: Number(readVal("f-priority")) || 0,
        contextWindow: Number(readVal("f-cw")) || 0,
      };
    }

    async function save(andActivate) {
      if (f.saving) return;
      const body = buildBody(andActivate);
      if (!body.profileName || !body.model) {
        toast("请填写名称与模型", "err");
        if (isNew && !body.profileName && f.step < 2) goStep(2);
        else if (isNew && f.step !== 3) goStep(3);
        return;
      }
      f.saving = true;
      document.querySelectorAll("[data-llm-foot]").forEach((b) => { b.disabled = true; });
      try {
        let savedId = isNew ? 0 : profile.profileId;
        if (isNew) {
          const r = await api("/business/llm/profile", { method: "POST", body });
          savedId = (r.data && r.data.profileId) || 0;
        } else {
          await api("/business/llm/profile", { method: "PUT", body });
        }
        if (isNew && andActivate && savedId) {
          try {
            await api("/business/llm/profile/active/" + savedId, { method: "PUT" });
          } catch (e) {
            toast(`已保存但激活失败：${e.message}；可在卡片上点「设为激活」`, "warn");
          }
        }
        toast(isNew ? (andActivate ? `已新建并激活：${body.profileName}` : `已新建：${body.profileName}`) : "已保存");
        humanUI.closeSheet(true);
        if (onSaved) onSaved();

        if (body.baseUrl && (body.apiKey || (profile && profile.apiKeyHint))) {
          api("/business/llm/probe", {
            method: "POST",
            body: { format: body.format, baseUrl: body.baseUrl, apiKey: body.apiKey, model: body.model, proxy: body.proxy, profileId: savedId || 0 },
          }).then((r) => {
            const res = r.data || {};
            if (res.ok) toast(`「${body.profileName}」连通验证通过`);
            else toast(`「${body.profileName}」已保存，但连通验证未通过：${humanizeTestError(res.error_human || (res.attempts && res.attempts[0] && res.attempts[0].error) || "")}`, "err");
          }).catch(() => {});
        }
      } catch (e) {
        toast("保存失败：" + e.message, "err");
        f.saving = false;
        document.querySelectorAll("[data-llm-foot]").forEach((b) => { b.disabled = false; });
      }
    }

    function bindPresetEvents() {
      if (!isNew) return;
        document.querySelectorAll("[data-cat-chip]").forEach((b) => {
          b.onclick = (ev) => {
            ev.preventDefault();
            f.presetCategory = b.getAttribute("data-cat-chip") || "all";
            document.querySelectorAll("[data-cat-chip]").forEach((x) => x.classList.toggle("active", x === b));
            applyPresetFilter();
          };
        });
        document.querySelectorAll(".llm-preset-card").forEach((card) => {
          card.onclick = (ev) => {
            ev.preventDefault();
            const id = card.getAttribute("data-pid");
            if (f.presetId === id) { goStep(2); return; }
            pickPreset(presets.find((p) => p.id === id));
          };
        });
        const search = $("#hu-preset-search");
        if (search) {
          search.oninput = () => applyPresetFilter();
          search.onkeydown = (ev) => {
            if (ev.key === "Enter") {
              ev.preventDefault();
              const first = [...document.querySelectorAll(".llm-preset-card")].find((c) => c.style.display !== "none");
              if (first) {
                const id = first.getAttribute("data-pid");
                pickPreset(presets.find((p) => p.id === id));
                goStep(2);
              }
            }
          };
        }
    }

    function bindOnce() {
      bindPresetEvents();
      const eye = $("#f-key-eye");
      if (eye) eye.onclick = (ev) => {
        ev.preventDefault();
        const k = $("#f-key");
        if (k) { k.type = k.type === "password" ? "text" : "password"; eye.classList.toggle("on", k.type === "text"); }
      };
      const baseEl = $("#f-base");
      if (baseEl) baseEl.addEventListener("blur", () => { urlBlur(); });
      const modelEl = $("#f-model");
      if (modelEl) {
        modelEl.addEventListener("blur", () => { inferMeta(modelEl.value); });
        modelEl.addEventListener("input", () => filterModelChips());
        modelEl.addEventListener("focus", () => { filterModelChips(); });
      }
      const cwEl = $("#f-cw");
      if (cwEl) cwEl.addEventListener("input", () => { f.cwTouched = true; });
      const visEl = $("#f-vision");
      if (visEl) visEl.addEventListener("change", () => {
        const mode = visEl.value;
        const hint = $("#llm-vision-hint-text");
        if (hint) {
          if (mode === "on") hint.textContent = "支持图片输入（用户指定）";
          else if (mode === "off") hint.textContent = "仅文本，不发图片（用户指定）";
          else hint.textContent = visionConclusionText(f.vision, f.visionSource);
        }
      });
      const fmtSel = $("#f-format");
      if (fmtSel) fmtSel.addEventListener("change", () => updateMtfState());
      const uaPreset = $("#f-ua-preset");
      if (uaPreset) uaPreset.addEventListener("change", () => {
        const found = UA_PRESETS.find((u) => u.value === uaPreset.value);
        const uaIn = $("#f-ua");
        if (found && uaIn) uaIn.value = found.ua;
      });
      const lmBtn = $("#llm-load-models");
      if (lmBtn) lmBtn.onclick = (ev) => { ev.preventDefault(); loadModels(); };

      const foot = $("#hu-sheet-foot");
      if (foot) foot.onclick = (ev) => {
        const b = ev.target.closest("[data-llm-foot]");
        if (!b || b.disabled) return;
        const act = b.getAttribute("data-llm-foot");
        if (act === "next") {
          if (f.step === 1 && !f.presetId) { toast("先选择一个厂商预设", "err"); return; }
          if (f.step === 2) {
            if (!readVal("f-name").trim()) { toast("先填写名称", "err"); $("#f-name")?.focus(); return; }
            if (!readVal("f-key").trim()) { toast("先粘贴 API Key（没有 Key 的配置无法调用）", "err"); $("#f-key")?.focus(); return; }
            if (f.presetId === "custom-relay" && !readVal("f-base").trim()) { toast("自定义中转站需要填写 Base URL", "err"); $("#f-base")?.focus(); return; }
          }
          goStep(f.step + 1);
        } else if (act === "prev") goStep(f.step - 1);
        else if (act === "test") probe();
        else if (act === "saveonly") save(false);
        else if (act === "saveact") save(true);
        else if (act === "saveedit") save(false);
      };
      updateMtfState();
    }

    bindOnce();
    if (isNew) {
      api("/business/llm/presets")
        .then((r) => {
          presetsLoading = false;
          presets = mergePresetList(r && r.data && r.data.presets);
          if (f.step === 1) {
            const pane1 = document.querySelector('[data-llm-pane="1"]');
            if (pane1) {
              pane1.innerHTML = renderNewStep1Html();
              bindPresetEvents();
            }
          }
        })
        .catch(() => { presetsLoading = false; });
    }
  }

  /* ==================== 主视图 ==================== */

  ctx.views.llm = async (el) => {
    let data = await loadAll();
    let tab = state.llmWorkbenchTab || "profiles";

    async function rerender() {
      data = await loadAll();
      render(data);
    }

    function render({ d, plist, memberMap }) {
      const cards = plist.map((p) => {
        const name = p.profileName || p.profile_name || p.name || "";
        const m = memberMap.get(String(p.profileId));
        const h = healthOf(p, m);
        const fmt = p.format || "openai";
        return `<div class="card hu-card${p.isDefault ? " active-config" : ""} llm-card" data-card-id="${p.profileId}">` +
          '<div class="hu-card-title llm-card-head">' +
            `<span class="llm-star" style="color:${p.isDefault ? "var(--warn)" : "var(--muted)"}" title="${p.isDefault ? "当前激活" : "未激活"}">${p.isDefault ? "★" : "☆"}</span>` +
            `<span class="llm-card-name">${esc(name)}</span>` +
            `<span class="llm-fmt-tag">${esc(FORMAT_BADGE[fmt] || String(fmt).toUpperCase())}</span>` +
            (p.vision ? '<span class="fp-badge fp-badge-med">视觉</span>' : "") +
            `<span class="llm-health-wrap"><span class="hu-pill hu-${h.tone}" title="${esc(h.hint || "")}">${esc(h.label)}</span></span>` +
          "</div>" +
          `<code class="llm-card-model">${esc(p.model || "")}</code>` +
          `<div class="llm-card-sub mono">${esc(p.apiKeyHint || "未填 Key")} <span class="fp-muted">· 优先级 ${Number(p.priority) || 0}</span></div>` +
          `<div class="llm-card-sub">${esc(p.baseUrl || "(未配置 Base URL)")}${p.remark ? ` <span class="fp-muted">· ${esc(p.remark)}</span>` : ""}</div>` +
          '<div class="llm-card-actions">' +
            `<button type="button" class="btn btn-sm" data-act="activate" data-id="${p.profileId}"${p.isDefault ? " disabled" : ""}>${p.isDefault ? "已激活" : "设为激活"}</button>` +
            `<button type="button" class="btn btn-sm" data-act="test" data-id="${p.profileId}">测试</button>` +
            `<button type="button" class="btn btn-sm" data-act="edit" data-id="${p.profileId}">编辑</button>` +
            `<button type="button" class="btn btn-sm btn-danger" data-act="del" data-id="${p.profileId}" title="删除配置" aria-label="删除 ${esc(name)}">删除</button>` +
          "</div>" +
        "</div>";
      }).join("");

      el.innerHTML =
        '<div class="llm-page">' +
          '<div class="pg-head"><h1 class="pg-title">LLM</h1><p class="pg-sub">格式 / 模型 / 限流等运行参数由全部 Agent 共享；点击卡片编辑，星标为当前激活配置。</p></div>' +
          '<div class="card">' +
            '<div class="card-head">' +
              '<div><b>模型与路由</b><span class="fp-muted" style="margin-left:8px">通道角色路由 + 连接测试 + 额度状态</span></div>' +
              '<span class="ops">' +
                '<button type="button" class="btn btn-sm" id="lp-pool-btn">轮询与熔断' + (d.strategy ? " · " + esc(d.strategy) : "") + "</button>" +
                '<button type="button" class="btn btn-sm" id="lp-gw">模型网关</button>' +
                '<button type="button" class="btn btn-primary btn-sm" id="lp-add">＋ 新建</button>' +
              "</span>" +
            "</div>" +
            '<div class="card-body">' +
              '<div class="tabs" style="margin-bottom:12px">' +
                `<button type="button" class="tab${tab === "profiles" ? " active" : ""}" data-ltab="profiles">模型配置</button>` +
                `<button type="button" class="tab${tab === "pool" ? " active" : ""}" data-ltab="pool">通道池状态</button>` +
                `<button type="button" class="tab${tab === "records" ? " active" : ""}" data-ltab="records">调用记录与成本</button>` +
              "</div>" +
              (tab === "profiles"
                ? '<div class="llm-grid">' + cards + (plist.length === 0 ? '<div class="empty">暂无配置，点击右上角「＋ 新建」添加模型通道，或在「模型网关」一键生成免费通道组合。</div>' : "") + "</div>" +
                  '<div id="lp-prof-out" style="margin-top:10px"></div>'
                : tab === "pool"
                  ? renderPoolTable(d)
                  : '<div id="lp-records"></div>') +
            "</div>" +
          "</div>" +
        "</div>";

      $("#lp-add").onclick = () => openEditor(null, rerender);
      const gwBtn = $("#lp-gw");
      if (gwBtn) gwBtn.onclick = () => { location.hash = "#/gateway"; };
      const poolBtn = $("#lp-pool-btn");
      if (poolBtn) poolBtn.onclick = () => openPoolModal(d);
      el.querySelectorAll("[data-ltab]").forEach((b) => {
        b.onclick = async () => {
          tab = b.dataset.ltab;
          state.llmWorkbenchTab = tab;
          data = await loadAll();
          render(data);
        };
      });
      el.querySelectorAll(".llm-card").forEach((c) => {
        c.onclick = (ev) => {
          if (ev.target.closest("button")) return;
          const p = plist.find((x) => String(x.profileId) === c.dataset.cardId);
          if (p) openEditor(p, rerender);
        };
      });
      el.querySelectorAll("button[data-act]").forEach((b) => {
        b.onclick = async () => {
          const id = b.dataset.id;
          const p = plist.find((x) => String(x.profileId) === id);
          const out = $("#lp-prof-out");
          try {
            if (b.dataset.act === "edit") { if (p) openEditor(p, rerender); }
            else if (b.dataset.act === "activate") {
              await api("/business/llm/profile/active/" + id, { method: "PUT" });
              toast("已激活");
              await rerender();
            } else if (b.dataset.act === "del") {
              const ok = await humanUI.confirmDialog({
                title: "删除模型配置",
                description: `确认删除「${p ? (p.profileName || p.profile_name) : ""}」？引用它的任务与 Agent 将切换至其它可用通道。`,
                confirmText: "删除",
                danger: true,
              });
              if (!ok) return;
              await api("/business/llm/profile/" + id, { method: "DELETE" });
              toast("已删除");
              await rerender();
            } else if (b.dataset.act === "test") {
              b.disabled = true;
              b.textContent = "测试中…";
              if (out) out.innerHTML = '<div class="fp-muted">正在发起连通性测试…</div>';
              const r = await api("/business/llm/test", { method: "POST", body: { profileId: Number(id) } });
              const res = r.data || {};
              const msg = res.error_human || res.error || res.message || (res.reply ? "回复：" + res.reply : "");
              if (out) {
                out.innerHTML = `<div class="llm-probe-banner ${res.ok ? "ok" : "fail"}"><b>${res.ok ? "✓ 测试通过" : "测试未通过"}</b>${msg ? `<div>${esc(humanizeTestError(msg))}</div>` : ""}${res.latencyMs || res.latency_ms ? `<span class="fp-muted">耗时 ${esc(res.latencyMs || res.latency_ms)}ms</span>` : ""}</div>`;
              }
              b.disabled = false;
              b.textContent = "测试";
            }
          } catch (e) {
            toast(e.message, "err");
            b.disabled = false;
            if (b.dataset.act === "test") b.textContent = "测试";
          }
        };
      });

      if (tab === "records") loadRecordsInto();
    }

    function renderPoolTable(d) {
      return dataTable(["ID", "名称", "模型", "优先级", "配额（用/限）", "冷却", "可用"], d.profiles || [], (p) =>
        "<tr><td>" + p.profileId + "</td><td><b>" + esc(p.profileName) + "</b></td><td class='mono'>" + esc(p.model) + "</td><td>" + (p.priority || 0) + "</td><td>" + (p.quotaUsed || 0) + " / " + (p.quotaLimit || "∞") + "</td><td>" + (p.cooling ? "是" : "否") + "</td><td>" + badge(p.available ? "可用" : "不可用", p.available ? "st-completed" : "st-failed") + "</td></tr>");
    }

    function openPoolModal(d) {
      const members = (d && d.profiles) || [];
      const html =
        '<div class="fp-modal-form">' +
          '<p class="fp-muted">通道池按角色与优先级选择可用配置；下方为当前熔断 / 冷却 / 配额占用运行态。</p>' +
          dataTable(["ID", "名称", "优先级", "配额", "状态"], members, (p) =>
            "<tr><td>" + p.profileId + "</td><td>" + esc(p.profileName) + "</td><td>" + (p.priority || 0) + "</td><td>" + (p.quotaUsed || 0) + "/" + (p.quotaLimit || "∞") + "</td><td>" + badge(p.available ? "可用" : (p.cooling ? "冷却中" : "不可用"), p.available ? "st-completed" : "st-failed") + "</td></tr>") +
          '<div class="fp-modal-foot"><button type="button" class="btn" id="llm-pool-close">关闭</button><button type="button" class="btn btn-primary" id="llm-pool-reset">重置熔断与游标</button></div>' +
        "</div>";
      openModal("轮询与熔断状态", html, true);
      document.querySelector("#modal-root #llm-pool-close").onclick = () => closeModal();
      document.querySelector("#modal-root #llm-pool-reset").onclick = async () => {
        try {
          await api("/business/llm/pool/reset", { method: "POST", body: {} });
          toast("已重置通道池熔断与轮询游标");
          closeModal();
          await rerender();
        } catch (e) { toast("重置失败：" + e.message, "err"); }
      };
    }

    async function loadRecordsInto() {
      const holder = $("#lp-records");
      if (!holder) return;
      const [recs, cost] = await Promise.all([
        api("/business/llm/records?limit=30").catch(() => ({ data: [] })),
        api("/business/llm/cost-report?days=7").catch(() => ({ data: {} })),
      ]);
      const records = recs.data || [];
      const cr = cost.data || {};
      const ct = cr.totals || {};
      holder.innerHTML =
        '<div class="fp-chips" style="margin-bottom:10px">' +
          badge("调用 " + (ct.calls ?? 0), "tier") + badge("Tokens " + (ct.tokens ?? 0), "tier") + badge("成本 $" + Number(ct.costUsd ?? 0).toFixed(4), "tier") +
        "</div>" +
        dataTable(["ID", "任务", "Agent", "通道", "模型", "状态", "Tokens", "耗时ms", "时间"], records, (r) =>
          "<tr><td>" + r.callId + "</td><td>" + r.taskId + "</td><td>" + esc(r.agent) + "</td><td>" + esc(r.profileName) + "</td><td class='mono'>" + esc(r.model) + "</td><td>" + badge(r.status, r.status === "success" ? "st-completed" : "st-failed") + "</td><td>" + r.totalTokens + "</td><td>" + r.latencyMs + "</td><td class='mono'>" + esc(r.createTime || fmtTime(r.createTime)) + "</td></tr>");
    }

    render(data);
  };
}
