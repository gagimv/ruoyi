import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function listenFree(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve(server.address().port));
  });
}

test("dev-server proxy cancels upstream SSE when client disconnects and still serves JSON", async () => {
  let upstreamClosed = false;
  const upstream = http.createServer((req, res) => {
    if (req.url.startsWith("/sse")) {
      res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
      res.write("event: hello\ndata: {\"ok\":true}\n\n");
      const iv = setInterval(() => {
        try { res.write("data: " + "x".repeat(256) + "\n\n"); } catch {}
      }, 40);
      res.on("close", () => { clearInterval(iv); upstreamClosed = true; });
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ code: 200, msg: "pong" }));
  });
  const upPort = await listenFree(upstream);
  const devPort = await (async () => {
    const s = http.createServer();
    const p = await listenFree(s);
    await new Promise((r) => s.close(r));
    return p;
  })();

  const child = spawn(process.execPath, [path.join(root, "dev-server.mjs"), String(devPort)], {
    env: { ...process.env, PORT: String(devPort), BACKEND_ORIGIN: "http://127.0.0.1:" + upPort, HTTP_PROXY: "", HTTPS_PROXY: "", http_proxy: "", https_proxy: "" },
    stdio: "ignore",
  });

  try {
    // 等待 dev-server 就绪
    await new Promise((resolve, reject) => {
      const t0 = Date.now();
      const tick = () => {
        const r = http.get({ host: "127.0.0.1", port: devPort, path: "/healthz" }, (res) => { res.resume(); resolve(); });
        r.on("error", () => { if (Date.now() - t0 > 8000) reject(new Error("dev-server 未启动")); else setTimeout(tick, 100); });
      };
      tick();
    });

    // 普通 JSON 代理仍正常
    const jsonBody = await new Promise((resolve, reject) => {
      http.get({ host: "127.0.0.1", port: devPort, path: "/api/ping" }, (res) => {
        let s = "";
        res.on("data", (c) => (s += c));
        res.on("end", () => resolve(s));
      }).on("error", reject);
    });
    assert.ok(jsonBody.includes('"pong"'), "JSON proxy body must pass through");

    // 打开 SSE 后立即断开客户端，上游 SSE 必须在超时前被关闭
    await new Promise((resolve) => {
      const req = http.get({ host: "127.0.0.1", port: devPort, path: "/api/sse" }, (res) => {
        res.once("data", () => { req.destroy(); resolve(); });
      });
      req.on("error", () => resolve());
      setTimeout(() => { req.destroy(); resolve(); }, 2000);
    });

    const t0 = Date.now();
    while (!upstreamClosed && Date.now() - t0 < 4000) {
      await new Promise((r) => setTimeout(r, 80));
    }
    assert.equal(upstreamClosed, true, "client disconnect must cancel upstream SSE promptly");
  } finally {
    try { child.kill("SIGKILL"); } catch {}
    await new Promise((r) => upstream.close(r));
  }
});
