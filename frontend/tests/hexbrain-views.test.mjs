import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { registerHexBrainViews } from "../public/views-hexbrain.js";
import { registerExpertCenterViews } from "../public/views-experts.js";
import { registerRsiViews } from "../public/views-rsi.js";

const pubDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../public");

function makeStubNode() {
  return {
    innerHTML: "",
    textContent: "",
    value: "",
    checked: false,
    disabled: false,
    files: [],
    style: {},
    dataset: {},
    onclick: null,
    onchange: null,
    setAttribute() {},
  };
}

function makeContainer() {
  const cache = new Map();
  return {
    innerHTML: "",
    isConnected: true,
    querySelector(sel) {
      if (!cache.has(sel)) cache.set(sel, makeStubNode());
      return cache.get(sel);
    },
    querySelectorAll() {
      return [];
    },
  };
}

function makeCtx(apiImpl, state) {
  const views = {};
  globalThis.window = { RUOYI_API_BASE: "/api" };
  return {
    views,
    state,
    api: apiImpl,
    esc: (s) => String(s == null ? "" : s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c])),
    badge: (t) => String(t),
    toast: () => {},
  };
}

test("HB-VIEW-01: HexBrain view mounts without ReferenceError and manages pageTimer lifecycle", async () => {
  const state = { page: "hexbrain", pageTimer: null };
  const api = async (p, opts) => {
    if (p === "/business/hexbrain/status") {
      return { data: { reports: 15316, with_writeup: 158, writeup_pct: 1, runningTasks: [], detailsAutoEnabled: false, sections: 10, bypass_reports: 30, techniques: 2020, cves_with_check: 5120, cves: 6365, kev_exploited: 1245, subdomains_total: 864123, surface_programs: 79, logos_saved: 0, logo_urls_known: 0 } };
    }
    if (p.startsWith("/business/hexbrain/programs")) {
      return { data: { programs: [{ name: "Mail.ru", reports: 896, subdomains: 0, logoFile: "" }] } };
    }
    if (p.includes("/business/hexbrain/tools/")) {
      return { data: { text: "tool-ok", data: { reports: [{ id: 1, title: "t" }] } } };
    }
    throw new Error("unexpected api " + p + " " + JSON.stringify(opts || {}));
  };
  const ctx = makeCtx(api, state);
  registerHexBrainViews(ctx);
  assert.equal(typeof ctx.views.hexbrain, "function");

  // Patch timers to capture the callback deterministically.
  const origSetInterval = globalThis.setInterval;
  const origClearInterval = globalThis.clearInterval;
  let capturedFn = null;
  let cleared = 0;
  let fakeId = 42;
  globalThis.setInterval = (fn) => { capturedFn = fn; return fakeId; };
  globalThis.clearInterval = (id) => { if (id === fakeId) cleared += 1; };

  try {
    const el = makeContainer();
    await ctx.views.hexbrain(el, { query: "oauth" });
    assert.match(el.innerHTML, /HexBrain 情报库/);
    assert.match(el.innerHTML, /15,316/);
    assert.ok(state.pageTimer !== null, "pageTimer should be registered on mount");

    // Silent tick updates stats without re-rendering shell (form innerHTML untouched).
    assert.ok(capturedFn, "interval callback captured");
    capturedFn();
    await new Promise((r) => setTimeout(r, 20));
    const prog = el.querySelector("#hb-sync-progress");
    assert.match(prog.textContent, /158 \/ 15,316/);

    // Navigating away causes next tick to clean up timer.
    state.page = "tasks";
    capturedFn();
    assert.equal(state.pageTimer, null);
    assert.ok(cleared >= 1);
  } finally {
    globalThis.setInterval = origSetInterval;
    globalThis.clearInterval = origClearInterval;
  }
});

test("HB-VIEW-02: Experts and RSI views mount cleanly with shared ctx", async () => {
  const state = { page: "experts", pageTimer: null };
  const api = async (p) => {
    if (p.startsWith("/business/experts")) {
      return { data: { items: [{ agentKey: "hexbrain_analyst", agentName: "HB Analyst", source: "hexbrain", enabled: true, canInvoke: true, invokeExpose: true, effectiveToolCount: 20, schemaToolCount: 20, hexbrainToolsCount: 11, routeKeywords: [] }], invocations: [] } };
    }
    if (p.startsWith("/business/task/list")) return { rows: [{ taskId: 1, taskName: "t", target: "example.com" }] };
    if (p.includes("/invocations")) return { data: { items: [] } };
    if (p === "/business/rsi/lineages") return { data: { lineages: [{ lineageId: "default" }] } };
    if (p.startsWith("/business/rsi/lineages/")) return { data: { lineage: { lineage_id: "default", active_version_id: 1, s_best: 0 }, versions: [], history: [], components: ["prompt"], lessons: [] } };
    if (p === "/business/rsi/cases") return { data: { cases: [] } };
    if (p === "/business/rsi/runs") return { data: { runs: [] } };
    if (p.startsWith("/business/rsi/versions/") && p.endsWith("/evaluate")) {
      return { data: { S: 0.5, C: 120, missing: 0, evalId: 9 } };
    }
    return { data: {} };
  };
  const ctx = makeCtx(api, state);
  registerExpertCenterViews(ctx);
  registerRsiViews(ctx);

  const el1 = makeContainer();
  await ctx.views.experts(el1, { key: "hexbrain_analyst" });
  assert.match(el1.innerHTML, /专家 Agent 调用中心/);
  assert.ok(!el1.innerHTML.includes("加载失败"));

  const el2 = makeContainer();
  await ctx.views.rsi(el2, {});
  assert.match(el2.innerHTML, /Agent RSI Harness 自进化/);
  // Click "评估当前 Active（evolve sim）": must use ui.detail lineage, not render()-local d.
  await el2.querySelector("#ev-active-evolve").onclick();
  assert.match(el2.querySelector("#ev-out").innerHTML, /split=evolve/);
  assert.match(el2.querySelector("#ev-out").innerHTML, /evalId #9/);
});

test("HB-VIEW-03: static guard — every views-*.js module referencing state. destructures state from ctx", () => {
  const files = fs.readdirSync(pubDir).filter((f) => f.startsWith("views-") && f.endsWith(".js"));
  assert.ok(files.length >= 10);
  for (const f of files) {
    const src = fs.readFileSync(path.join(pubDir, f), "utf8");
    // Strip comments before checking for bare state usage outside function parameter names.
    const noComments = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
    if (!/\bstate\./.test(noComments)) continue;
    const fromCtx = /const\s*\{[^}]*\bstate\b[^}]*\}\s*=\s*ctx/.test(noComments);
    const fromParam = /function\s+register\w*\s*\(\s*\{[^}]*\bstate\b[^}]*\}/.test(noComments);
    assert.ok(fromCtx || fromParam, `${f} uses state.* without destructuring state from ctx`);
  }
});
