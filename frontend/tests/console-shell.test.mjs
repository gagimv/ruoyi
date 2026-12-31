import test from "node:test";
import assert from "node:assert/strict";
import { DOMAINS, PAGE_META, resolveDomains, domainForPage, classifyHeader, fmtBytesGB, fmtRunTimeCompact } from "../public/console-shell.js";

const ALL_KEYS = [
  "dashboard", "chat", "tasks", "findings", "traffic", "commands", "llmrecords", "assets", "sync", "workspace",
  "llm", "gateway", "agents", "experts", "hexbrain", "detection", "mcp", "skills", "toolmgr", "notify", "vulnintel",
  "knowledge", "help", "proxy", "clash", "ssh", "tools", "c2", "payload", "webshells", "intercept", "asset-intercept",
  "approvals", "logs", "settings",
  "workbench", "scopes", "reports", "harness", "rsi", "babel", "engine", "credentials", "templates", "eval", "lateral", "ops",
  "users", "roles", "dicts", "configs", "notices",
  "online", "operlog", "logininfor", "server",
];

const mockNav = [
  { group: "功能", items: ALL_KEYS.slice(0, 10).map((key) => ({ key, title: key, perm: "p1" })) },
  { group: "系统", items: ALL_KEYS.slice(10, 35).map((key) => ({ key, title: key, perm: "p1" })) },
  { group: "扩展功能", items: ALL_KEYS.slice(35, 47).map((key) => ({ key, title: key, perm: "p1" })) },
  { group: "系统管理", items: ALL_KEYS.slice(47, 52).map((key) => ({ key, title: key, perm: "admin:p" })) },
  { group: "系统监控", items: ALL_KEYS.slice(52).map((key) => ({ key, title: key, perm: "admin:p" })) },
];

test("Console 域导航覆盖全部 56 个现有后台路由且无重复", () => {
  const resolved = resolveDomains(mockNav, () => true, (k, d) => d);
  const seen = resolved.flatMap((d) => d.items.map((it) => it.key));
  assert.equal(seen.length, 56);
  assert.equal(new Set(seen).size, 56);
  for (const k of ALL_KEYS) assert.ok(seen.includes(k), "missing route " + k);
});

test("权限过滤生效且空域被隐藏，未显式映射的新增路由自动兜底", () => {
  const noAdmin = resolveDomains(mockNav, (perm) => perm !== "admin:p", (k, d) => d);
  assert.ok(noAdmin.flatMap((d) => d.items.map((i) => i.key)).every((k) => !["users", "roles", "server"].includes(k)));
  const withNew = resolveDomains([...mockNav, { group: "系统管理", items: [{ key: "future-page", title: "新页", perm: "admin:p" }] }], () => true, (k, d) => d);
  const gov = withNew.find((d) => d.id === "governance");
  assert.ok(gov.items.some((i) => i.key === "future-page"));
});

test("domainForPage 与面包屑匹配", () => {
  const resolved = resolveDomains(mockNav, () => true, (k, d) => d);
  const { domain, item } = domainForPage("approvals", resolved);
  assert.equal(domain.id, "actions");
  assert.equal(item.key, "approvals");
  assert.equal(domainForPage("nonexist", resolved).domain.id, "situation");
});

test("PAGE_META 不含悬空结构", () => {
  for (const [k, meta] of Object.entries(PAGE_META)) {
    assert.equal(typeof meta.desc, "string");
    assert.ok(meta.desc.length > 0, k);
    if (meta.actions) {
      for (const a of meta.actions) assert.ok(a.label && (a.sel || a.text));
    }
  }
});

test("表格列分类与格式化助手", () => {
  assert.equal(classifyHeader("ID", 1, 11), "oc-col-id");
  assert.equal(classifyHeader("更新时间", 9, 11), "oc-col-time");
  assert.equal(classifyHeader("状态", 4, 11), "oc-col-status");
  assert.equal(classifyHeader("操作", 10, 11), "oc-col-ops");
  assert.equal(fmtBytesGB(8 * 1024 ** 3), "8G");
  assert.equal(fmtRunTimeCompact("0 天 2 小时 38 分钟"), "2h38m");
  assert.equal(fmtRunTimeCompact("3 天 1 小时 5 分钟"), "3d 1h");
});

test("代码与文件名不含外部参照品牌字样及旧命名前缀", async () => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const { fileURLToPath } = await import("node:url");
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const brandPat = new RegExp(["po", "jun"].join(""), "i");
  const legacyPrefix = new RegExp(["p", "j-"].join(""), "i");
  const filesToScan = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === "node_modules") continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else filesToScan.push(full);
    }
  };
  walk(path.join(root, "public"));
  walk(path.join(root, "tests"));
  filesToScan.push(path.join(root, "package.json"));
  for (const f of filesToScan) {
    assert.ok(!brandPat.test(path.basename(f)), `forbidden brand in filename: ${f}`);
    const buf = fs.readFileSync(f);
    // 跳过二进制图片/字体资源
    const ext = path.extname(f).toLowerCase();
    if ([".png", ".jpg", ".jpeg", ".ico", ".gif", ".webp"].includes(ext)) continue;
    const text = buf.toString("utf8");
    assert.ok(!brandPat.test(text), `forbidden brand string in ${f}`);
    assert.ok(!legacyPrefix.test(text), `forbidden legacy prefix in ${f}`);
  }
  assert.ok(!fs.existsSync(path.join(root, "public", ["p", "jun-shell.js"].join(""))));
});
