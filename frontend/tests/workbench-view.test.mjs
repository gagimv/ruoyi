import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  WB_GROUPS,
  WB_TABS,
  isValidWbTab,
  groupForWbTab,
  fmtCompactNum,
  relTimeStr,
  parseBackendTime,
  intentBucket,
  filterWbIntents,
  activityCategory,
  activityMatchesSession,
  createWorkbenchView,
} from "../public/workbench-view.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pub = path.join(root, "public");

test("WB-01 keeps every original workbench tab key and adds grouped Console-style tabs", () => {
  const original = ["overview", "assets", "findings", "artifacts", "traffic", "coverage", "intercept", "reports", "chat", "settings"];
  for (const key of original) assert.ok(isValidWbTab(key), `missing original tab ${key}`);
  const keys = WB_TABS.map((t) => t.key);
  assert.equal(new Set(keys).size, keys.length, "duplicate workbench tab keys");
  assert.equal(WB_TABS[0].key, "chat", "chat/sessions should be the first tab (default 作战台)");
  assert.deepEqual(WB_GROUPS.map((g) => g.key), ["ops", "situation", "output"]);
  for (const t of WB_TABS) assert.ok(WB_GROUPS.some((g) => g.key === t.group), `bad group for ${t.key}`);
  assert.equal(groupForWbTab("broadcast"), "ops");
  assert.equal(groupForWbTab("intents"), "situation");
  assert.equal(groupForWbTab("retests"), "output");
  assert.equal(groupForWbTab("unknown"), "situation");
});

test("WB-02 fmtCompactNum and relTimeStr format bounded human-readable values", () => {
  assert.equal(fmtCompactNum(0), "0");
  assert.equal(fmtCompactNum(890), "890");
  assert.equal(fmtCompactNum(8900), "8.9k");
  assert.equal(fmtCompactNum(2120000000), "2120M");
  const nowStr = new Date(Date.now() - 5 * 60 * 1000).toISOString().slice(0, 19).replace("T", " ");
  assert.equal(relTimeStr(nowStr), "5 分钟前");
  assert.equal(relTimeStr(""), "");
});

test("WB-03 intentBucket and filterWbIntents filter/sort without mutating source order", () => {
  const intents = [
    { intentId: 3, state: "done", summary: "nmap scan", tokens: 1200 },
    { intentId: 9, state: "running", summary: "verify root shell", worker: "w-2", tokens: 500 },
    { intentId: 5, state: "exhausted", summary: "fuzz api", stopReason: "budget", tokens: 9000 },
    { intentId: 2, state: "open", summary: "crawl", tokens: 10 },
  ];
  const snapshot = JSON.stringify(intents);
  assert.equal(intentBucket("claimed"), "running");
  assert.equal(intentBucket("exhausted"), "blocked");
  assert.equal(intentBucket("completed"), "done");
  const activeFirst = filterWbIntents(intents, { sort: "active_first" });
  assert.deepEqual(activeFirst.map((i) => i.intentId), [9, 2, 5, 3]);
  assert.equal(JSON.stringify(intents), snapshot, "source array must not be reordered in place");
  assert.deepEqual(filterWbIntents(intents, { state: "blocked" }).map((i) => i.intentId), [5]);
  assert.deepEqual(filterWbIntents(intents, { q: "ROOT" }).map((i) => i.intentId), [9]);
  assert.equal(filterWbIntents(intents, { sort: "tokens_desc" })[0].intentId, 5);
});

test("WB-04 activityCategory and activityMatchesSession route virtual sessions cleanly", () => {
  assert.equal(activityCategory({ kind: "finding_created" }), "finding");
  assert.equal(activityCategory({ kind: "hint_added" }), "hint");
  assert.equal(activityCategory({ kind: "llm_retry" }), "system");
  assert.equal(activityCategory({ kind: "intent_started" }), "intent");
  const act = { kind: "intent_progress", actor: "worker-1", message: "意图 #42 正在验证" };
  assert.ok(activityMatchesSession("intent:42", act));
  assert.ok(!activityMatchesSession("intent:420", act), "must not prefix-match #42 into #420");
  assert.ok(activityMatchesSession("planner", { kind: "plan_round", actor: "main", message: "" }));
  assert.ok(activityMatchesSession("system", { kind: "llm_failover", actor: "engine", message: "" }));
  assert.ok(!activityMatchesSession("main", act));
});

test("WB-05 app.js delegates workbench to modular view and styles/version are wired", () => {
  const app = fs.readFileSync(path.join(pub, "app.js"), "utf8");
  const css = fs.readFileSync(path.join(pub, "console-theme.css"), "utf8");
  const html = fs.readFileSync(path.join(pub, "index.html"), "utf8");
  const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
  assert.match(app, /import \{ createWorkbenchView \} from "\.\/workbench-view\.js"/);
  assert.match(app, /views\.workbench = createWorkbenchView\(\{/);
  assert.doesNotMatch(app, /views\.workbench = async/);
  assert.match(css, /body\.oc-admin \.wb-sess-layout/);
  assert.match(css, /table\.data\.wb-fixed-table/);
  assert.ok(html.includes("console-theme.css?v=20261231-oc4"));
  assert.ok(html.includes("app.js?v=20261231-oc4"));
  assert.ok(pkg.scripts.check.includes("public/workbench-view.js"));
  assert.equal(typeof createWorkbenchView({}), "function");
});

test("WB-06 parseBackendTime treats naive backend strings as UTC and handles epoch seconds/ms", () => {
  assert.equal(parseBackendTime("2026-12-31 11:50:24"), Date.parse("2026-12-31T11:50:24Z"));
  assert.equal(parseBackendTime("2026-12-31T11:50:24Z"), Date.parse("2026-12-31T11:50:24Z"));
  assert.equal(parseBackendTime("2026-12-31T19:50:24+08:00"), Date.parse("2026-12-31T11:50:24Z"));
  assert.equal(parseBackendTime(1798697005), 1798697005 * 1000);
  assert.equal(parseBackendTime(1798697005227), 1798697005227);
  assert.ok(Number.isNaN(parseBackendTime("")));
  assert.ok(Number.isNaN(parseBackendTime("not-a-date")));
  const twoHoursAgoUtc = new Date(Date.now() - 2 * 3600 * 1000).toISOString().slice(0, 19).replace("T", " ");
  assert.equal(relTimeStr(twoHoursAgoUtc), "2 小时前");
  const futureUtc = new Date(Date.now() + 60000).toISOString();
  assert.equal(relTimeStr(futureUtc), "刚刚");
});

test("WB-07 plan review, side question, traffic filters and chat reload handle are wired", () => {
  const wbSrc = fs.readFileSync(path.join(pub, "workbench-view.js"), "utf8");
  const chatSrc = fs.readFileSync(path.join(pub, "views-chat.js"), "utf8");
  assert.ok(wbSrc.includes('"/plan-review"') || wbSrc.includes('/plan-review"'), "plan-review endpoint must be called");
  assert.ok(wbSrc.includes('id="wb-plan-editor"') && wbSrc.includes('id="wb-plan-approve"'));
  assert.ok(wbSrc.includes('id="wb-menu-plan"') && wbSrc.includes('id="wb-menu-sideq"'));
  assert.ok(wbSrc.includes('id="wbt-method"') && wbSrc.includes('id="wbt-limit"'));
  assert.ok(chatSrc.includes("reloadMessagesFn = loadMessages") && chatSrc.includes("return reloadMessagesFn()"));
  assert.doesNotMatch(chatSrc, /reload\(\)\s*\{\s*return loadMessages\(\);/);
});
