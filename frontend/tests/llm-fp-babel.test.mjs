import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { humanizeTestError, UA_PRESETS, visionConclusionText } from "../public/llm-workbench.js";
import { formatFpTime, confidenceBadgeCls, sourceSummaryLines, filterFpRows } from "../public/fingerprint-view.js";
import {
  BABEL_PROMPT_BANNER_TITLE,
  isBabelPromptActivity,
  babelPromptDetail,
  babelPromptCardHtml,
  activityMatchesSession,
} from "../public/workbench-view.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pub = path.join(root, "public");
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));

test("LLM-01 humanizeTestError maps HTTP/network/model failures to actionable Chinese hints", () => {
  assert.match(humanizeTestError("401 invalid_api_key"), /Key 无效/);
  assert.match(humanizeTestError("HTTP 429 rate limit exceeded"), /限流/);
  assert.match(humanizeTestError("402 insufficient balance"), /余额不足/);
  assert.match(humanizeTestError("404 Not Found /v1/messages"), /端点路径或协议不匹配/);
  assert.match(humanizeTestError("dial tcp: no such host"), /网络不通/);
  assert.match(humanizeTestError("model not found: foo"), /模型名不存在/);
  assert.equal(humanizeTestError(""), "未知错误。");
});

test("LLM-02 UA presets and vision conclusion labels stay consistent and brand-free", () => {
  assert.ok(UA_PRESETS.length >= 5);
  const vals = new Set(UA_PRESETS.map((u) => u.value));
  assert.equal(vals.size, UA_PRESETS.length);
  assert.ok(vals.has(""));
  assert.match(visionConclusionText(true, "probe"), /支持图片输入（已探测）/);
  assert.match(visionConclusionText(false, "name"), /仅文本，不发图片（模型名推断）/);
});

test("LLM-03 app.js, console-shell.js and index.html wire fingerprint route and version oc4", () => {
  const app = fs.readFileSync(path.join(pub, "app.js"), "utf8");
  const shell = fs.readFileSync(path.join(pub, "console-shell.js"), "utf8");
  const html = fs.readFileSync(path.join(pub, "index.html"), "utf8");
  const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
  assert.match(app, /registerFingerprintViews/);
  assert.match(app, /key: "fingerprint"/);
  assert.match(shell, /"vulnintel", "fingerprint"/);
  assert.doesNotMatch(html, /20261231-oc[456]/);
  assert.ok(html.includes("20261231-oc7"));
  const css = fs.readFileSync(path.join(pub, "console-theme.css"), "utf8");
  assert.match(css, /\.wb-babel-item\s*\{[^}]*position:\s*sticky/);
  assert.ok(pkg.scripts.check.includes("public/fingerprint-view.js"));
});

test("FP-01 fingerprint helpers format timestamps, confidence badges, sources and filters", () => {
  assert.equal(formatFpTime("2026-12-31T12:34:56+00:00"), "2026-12-31 12:34:56");
  assert.equal(formatFpTime(""), "-");
  assert.equal(formatFpTime(null), "-");
  assert.equal(confidenceBadgeCls("high"), "fp-badge fp-badge-high");
  assert.equal(confidenceBadgeCls("medium"), "fp-badge fp-badge-med");
  assert.equal(confidenceBadgeCls("low"), "fp-badge fp-badge-low");
  const lines = sourceSummaryLines({ default: 15, upstream: 3375, learned: 2 });
  assert.deepEqual(lines[0], ["default（内置）", 15]);
  assert.deepEqual(lines[1], ["upstream（上游）", 3375]);
  assert.deepEqual(lines[2], ["learned（自学习）", 2]);
  assert.deepEqual(sourceSummaryLines(null)[0], ["default（内置）", 0]);

  const rows = [
    { component: "nginx", confidence: "high" },
    { component: "Nginx", confidence: "medium" },
    { component: "IIS", confidence: "high" },
  ];
  assert.equal(filterFpRows(rows, { confidence: "high" }).length, 2);
  assert.equal(filterFpRows(rows, { component: "NGINX" }).length, 2);
  assert.equal(filterFpRows(rows, { confidence: "high", component: "nginx" }).length, 1);
  assert.equal(filterFpRows(null, {}).length, 0);
});

test("BABEL-01 babel prompt activity detection, detail fallback and safe card rendering", () => {
  const a1 = { kind: "babel_prompt", actor: "planner", message: BABEL_PROMPT_BANNER_TITLE, payload: JSON.stringify({ detail: "【说明】\n目标（巴别语）：\nGOAL:https://t.example", tier: "L2" }), createTime: "2026-12-31T12:00:00Z" };
  assert.equal(isBabelPromptActivity(a1), true);
  assert.equal(activityMatchesSession("planner", a1), true);
  assert.equal(babelPromptDetail(a1), "【说明】\n目标（巴别语）：\nGOAL:https://t.example");
  const htmlOpen = babelPromptCardHtml(a1, esc, (t) => `T:${t}`, true);
  assert.match(htmlOpen, /class="wb-babel-card" open/);
  assert.match(htmlOpen, /巴别语翻译层已启用/);
  assert.match(htmlOpen, /GOAL:https:\/\/t\.example/);
  const htmlClosed = babelPromptCardHtml(a1, esc, (t) => `T:${t}`, false);
  assert.doesNotMatch(htmlClosed, /class="wb-babel-card" open/);

  const a2 = { kind: "plan", message: "other", payload: { babelGoal: "g1 <script>", babelDesc: "d1" } };
  assert.equal(isBabelPromptActivity(a2), false);
  assert.match(babelPromptDetail(a2), /目标（巴别语）：\ng1 <script>/);
  assert.doesNotMatch(babelPromptCardHtml(a2, esc, null), /<script>/);
});

test("BABEL-02 all conversation paths and agent messages are wired through babel layer on backend", () => {
  const srcRoot = path.resolve(pub, "../../crates/ruoyi-server/src");
  const lib = fs.readFileSync(path.join(srcRoot, "lib.rs"), "utf8");
  const engine = fs.readFileSync(path.join(srcRoot, "engine.rs"), "utf8");
  const chat = fs.readFileSync(path.join(srcRoot, "routes", "chat.rs"), "utf8");
  const workbench = fs.readFileSync(path.join(srcRoot, "routes", "workbench.rs"), "utf8");
  const layer = fs.readFileSync(path.join(srcRoot, "babel_layer.rs"), "utf8");
  assert.match(lib, /pub mod babel_layer;/);
  assert.match(lib, /\/business\/fingerprint\/status/);
  assert.match(engine, /ensure_task_babel/);
  assert.match(chat, /babel_layer::/);
  assert.match(workbench, /biz\.babel\.prompt_enabled/);
  assert.match(layer, /BANNER_TITLE/);
});

test("SEC-01 agent trigger edit/delete/toggle call mounted /business/triggers/{id} routes", () => {
  const aw = fs.readFileSync(path.join(pub, "agent-workbench.js"), "utf8");
  assert.doesNotMatch(aw, /\/business\/agents\/\$\{encodeURIComponent\(key\)\}\/triggers\/\$\{[^}]+\}/);
  assert.match(aw, /api\(`\/business\/triggers\/\$\{encodeURIComponent\(el\.dataset\.id\)\}`, \{ method: "DELETE" \}/);
  assert.match(aw, /body: \{ enabled: nextOn \}/);
  assert.match(aw, /api\(`\/business\/triggers\/\$\{encodeURIComponent\(id\)\}`, \{ method: "PUT"/);
});

test("SEC-02 backend security hardening and key-exfil guards wired", () => {
  const crateSrc = path.join(root, "../crates/ruoyi-server/src/routes");
  const common = fs.readFileSync(path.join(crateSrc, "common.rs"), "utf8");
  assert.doesNotMatch(common, /PathBuf::from\(file_name\)/);
  assert.match(common, /starts_with\(&root_canon\)/);
  assert.doesNotMatch(common, /fn _unused/);

  const llmKn = fs.readFileSync(path.join(crateSrc, "llm_knowledge.rs"), "utf8");
  assert.match(llmKn, /same_endpoint\(&r\.base_url, &p\.base_url\)/);
  assert.match(llmKn, /profile_key_never_sent_to_overridden_base_url/);

  const backup = fs.readFileSync(path.join(crateSrc, "backup.rs"), "utf8");
  assert.match(backup, /if !user\.admin \{\s*return Err\(ApiError::forbidden/);
  assert.match(backup, /Body::from_stream/);

  const plat = fs.readFileSync(path.join(crateSrc, "platform.rs"), "utf8");
  assert.match(plat, /fn ensure_conv_owner\(/);
  assert.match(plat, /let plain_mode = user\.admin &&/);
});

test("MFA-01 frontend login handles ticket expiry retry and recovery codes and OTP setup UX", () => {
  const app = fs.readFileSync(path.join(pub, "app.js"), "utf8");
  assert.match(app, /id="mfa-back"/);
  assert.match(app, /const enterMfaStep = \(token\)/);
  assert.match(app, /const resetMfaStep = \(\)/);
  assert.match(app, /usedRecoveryCode/);
  assert.match(app, /票据无效或已过期\|验证失败次数过多/);
  assert.match(app, /openMfaModal\(\(r\.data && r\.data\.recoveryCodes\) \|\| \[\]\)/);
  // RuoYi login page brand & copy untouched
  for (const t of ["SpringBoot", "Mybatis", "Shiro", "Thymeleaf", "Bootstrap", "你若不离不弃，我必生死相依", "ruoyi.vip"]) {
    assert.ok(app.includes(t), "missing RuoYi login copy: " + t);
  }
});

test("MFA-02 backend OTP storage encryption, anti-spray throttling and permission hardening wired", () => {
  const crateSrc = path.join(root, "../crates/ruoyi-server/src");
  const auth = fs.readFileSync(path.join(crateSrc, "routes/auth.rs"), "utf8");
  assert.match(auth, /render_captcha_svg/);
  assert.match(auth, /ip_spray_blocked_secs/);
  assert.match(auth, /state\.mfa\.peek\(&mfa_token\)/);
  assert.match(auth, /usedRecoveryCode/);
  const p2 = fs.readFileSync(path.join(crateSrc, "routes/platform2.rs"), "utf8");
  assert.match(p2, /crate::secret::encrypt\(&state\.config, &secret\)/);
  assert.match(p2, /禁止直接重置密钥/);
  const sys = fs.readFileSync(path.join(crateSrc, "routes/system.rs"), "utf8");
  assert.match(sys, /let shown = if user\.admin && crate::routes::backup::plain_enabled/);
});
