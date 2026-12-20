#!/usr/bin/env node
// 本地开发服务器：行为与 Cloudflare Worker 一致（静态资源 + /api 同源代理），无需 wrangler 即可预览前端。
// 用法：BACKEND_ORIGIN=http://127.0.0.1:8080 node dev-server.mjs [port]

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, "public");
const PORT = Number(process.env.PORT || process.argv[2] || 8787);
const BACKEND_ORIGIN = (process.env.BACKEND_ORIGIN || "http://127.0.0.1:8080").replace(/\/+$/, "");

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  res.end(body);
}

async function proxy(req, res) {
  const url = new URL(req.url, `http://127.0.0.1:${PORT}`);
  const targetPath = url.pathname.replace(/^\/api/, "") || "/";
  const target = BACKEND_ORIGIN + targetPath + url.search;
  try {
    const headers = {};
    for (const [k, v] of Object.entries(req.headers)) {
      if (["host", "connection", "content-length", "transfer-encoding"].includes(k.toLowerCase())) continue;
      headers[k] = v;
    }
    headers["x-forwarded-host"] = url.host;
    headers["x-forwarded-proto"] = "http";
    const init = { method: req.method, headers, redirect: "manual" };
    if (req.method !== "GET" && req.method !== "HEAD") {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      init.body = Buffer.concat(chunks);
    }
    const upstream = await fetch(target, init);
    const outHeaders = {};
    upstream.headers.forEach((v, k) => {
      if (["content-encoding", "content-length", "transfer-encoding", "connection"].includes(k.toLowerCase())) return;
      outHeaders[k] = v;
    });
    res.writeHead(upstream.status, outHeaders);
    // 流式转发（SSE / 长连接 / 大文件下载）：逐块写出，避免整体缓冲导致日志流与活动流永远收不到数据
    const isStream = String(outHeaders["content-type"] || "").includes("text/event-stream") || !upstream.body;
    if (!upstream.body) return res.end();
    const reader = upstream.body.getReader();
    res.flushHeaders?.();
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.length) {
          if (!res.write(Buffer.from(value))) {
            await new Promise((resolve) => res.once("drain", resolve));
          }
          if (isStream) res.flushHeaders?.();
        }
      }
    } catch (e) {
      // 客户端提前断开或上游中断：结束响应即可
    }
    res.end();
  } catch (err) {
    sendJson(res, 502, { code: 502, msg: "后端不可达（本地 dev-server）：" + String(err), backend: BACKEND_ORIGIN });
  }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${PORT}`);
  if (url.pathname === "/healthz") {
    return sendJson(res, 200, { status: "ok", role: "dev-server", backendOrigin: BACKEND_ORIGIN });
  }
  if (url.pathname.startsWith("/api/")) {
    return proxy(req, res);
  }
  let rel = decodeURIComponent(url.pathname);
  if (rel === "/") rel = "/index.html";
  const filePath = path.join(PUBLIC_DIR, path.normalize(rel));
  if (!filePath.startsWith(PUBLIC_DIR) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    const index = path.join(PUBLIC_DIR, "index.html");
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    return res.end(fs.readFileSync(index));
  }
  const ext = path.extname(filePath).toLowerCase();
  res.writeHead(200, { "content-type": MIME[ext] || "application/octet-stream", "cache-control": "no-store" });
  res.end(fs.readFileSync(filePath));
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`ruoyi-console dev server: http://127.0.0.1:${PORT}  (backend: ${BACKEND_ORIGIN})`);
});
