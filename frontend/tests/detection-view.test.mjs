import { test } from "node:test";
import assert from "node:assert/strict";
import { registerDetectionViews } from "../public/views-detection.js";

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

test("DET-VIEW-01: all six detection tabs mount cleanly without ReferenceError and preview button works", async () => {
  globalThis.window = { RUOYI_API_BASE: "/api" };
  const state = { page: "detection", pageTimer: null };
  const api = async (p, opts = {}) => {
    if (p === "/business/det/status") {
      return { data: { stats: { rulesTotal: 1614, iocsTotal: 2030, serviceHostIocs: 14, rulesBreakdown: [{ format: "sigma", support: "full", count: 413 }, { format: "suricata", support: "full", count: 862 }] } } };
    }
    if (p === "/business/det/sync/status") return { data: { running: false, lastState: "never_started", progress: "" } };
    if (p.startsWith("/business/det/rules?")) {
      return { data: { total: 1, items: [{ ruleUid: "suricata:3800002", title: "HexStrike UA", format: "suricata", framework: "hexstrike", level: "high", executionSupport: "full" }] } };
    }
    if (p.startsWith("/business/det/rule?")) {
      return { data: { ruleUid: "suricata:3800002", title: "HexStrike UA", rawText: "alert http any any -> any any (msg:\"t\"; sid:3800002;)" } };
    }
    if (p.startsWith("/business/det/iocs?")) {
      return { data: { total: 1, items: [{ type: "user_agent", value: "artex-readonly/1.0", confidence: "high", framework: "artex", serviceHost: false, reviewBy: "", sourceUrl: "https://example.test" }] } };
    }
    if (p.startsWith("/business/task/list")) return { rows: [{ taskId: 7, taskName: "demo-task", target: "example.com" }] };
    if (p === "/business/det/preview") {
      return {
        data: {
          httpPreview: { ruleHitsCount: 1, highLevelRuleHitsCount: 1, iocHitsCount: 0, ruleHits: [{ ruleUid: "suricata:3800002", title: "HexStrike UA", level: "high", format: "suricata" }] },
          commandPreview: null,
          note: "ok",
        },
      };
    }
    if (p === "/business/det/replay") {
      return { data: { eventsEvaluated: 2, rulesEvaluated: 10, triggeredRulesCount: 1, totalMatches: 1, summaryByRule: [{ ruleUid: "suricata:3800002", title: "HexStrike UA", level: "high", matchCount: 1, sampleEvidence: [{ trafficId: 9 }] }] } };
    }
    throw new Error(`unexpected api call ${p} ${JSON.stringify(opts)}`);
  };

  const views = {};
  const ctx = {
    views,
    state,
    api,
    esc: (s) => String(s == null ? "" : s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c])),
    badge: (t) => String(t),
    toast: () => {},
  };
  registerDetectionViews(ctx);
  assert.equal(typeof views.detection, "function");

  const markers = {
    overview: "AI 攻防检测与 OPSEC 自评",
    rules: "suricata:3800002",
    iocs: "artex-readonly/1.0",
    preview: "发包前规则静态预检",
    replay: "执行离线规则回放",
    honey: "Honeyguard v2",
  };
  for (const tab of Object.keys(markers)) {
    const el = makeContainer();
    await views.detection(el, { tab });
    assert.ok(el.innerHTML.includes(markers[tab]), `tab ${tab} missing marker; html=${el.innerHTML.slice(0, 200)}`);
    assert.ok(!el.innerHTML.includes("加载失败"), `tab ${tab} should not show 加载失败`);

    if (tab === "preview") {
      // Simulate clicking run preview button
      await el.querySelector("#pv-run").onclick();
      assert.ok(el.querySelector("#pv-result").innerHTML.includes("HTTP 规则命中 1"));
    }
    if (tab === "rules") {
      // Simulate clicking detail button programmatically via cached stub? Detail buttons come from querySelectorAll (empty in stub);
      // verify detail html helper indirectly by directly testing API path via initial state not needed here.
    }
  }
});
