# Camoufox / Chromium 反检测浏览器桥：由 ruoyi-harness::camoufox 通过独立 Python 子进程调用。
# - 强制关闭上游反机器人遥测（telemetry=False + CAMOUCAT_TELEMETRY=0 / DO_NOT_TRACK=1）
# - 指纹与宿主 OS 一致（Camoucat os=host_os、block_webrtc=True、humanize=True、disable_coop=True、真实时间流逝，不用 --virtual-time-budget）
# - 每个 http(s) 请求（含跳转与子资源）通过 loopback 回调交由 RuoYi scope_guard 精确裁决（fail-closed）
# - 结果写入 result_path 指定 JSON 文件（原子替换），不受第三方库 stdout 打印污染；结束使用 os._exit 防驱动进程挂起。
import json
import os
import signal
import sys
import threading
import time
import urllib.request
from urllib.parse import unquote, urlparse

# 在任何 camoufox / camoucore 导入前关闭遥测
os.environ["CAMOUCAT_TELEMETRY"] = "0"
os.environ["CAMOUFOX_TELEMETRY"] = "0"
os.environ["DO_NOT_TRACK"] = "1"


class StateBox:
    def __init__(self, result_path):
        self.result_path = result_path
        self.payload = {"ok": False, "error": "not finished"}
        self.done = False


def _atomic_write_json(path, obj):
    data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
    os.replace(tmp, path)


def emit_and_exit(box, code=0):
    try:
        box.done = True
        _atomic_write_json(box.result_path, box.payload)
    except Exception:
        pass
    # 确保落盘后立刻退出，避免 Playwright Node 驱动管道/后台线程阻塞退出
    os._exit(code)


def watchdog_loop(box, budget_s):
    deadline = time.time() + budget_s
    while not box.done and time.time() < deadline:
        time.sleep(0.5)
    if not box.done:
        try:
            box.payload.setdefault("ok", False)
            box.payload["error"] = (box.payload.get("error") or "") + f" [hard timeout after {budget_s:.0f}s]"
        except Exception:
            box.payload = {"ok": False, "error": "browser hard timeout"}
        # 清理同进程组的浏览器子进程后退出
        try:
            _atomic_write_json(box.result_path, box.payload)
        except Exception:
            pass
        try:
            if hasattr(os, "getpgid") and os.getpgid(0) == os.getpid():
                os.killpg(0, signal.SIGKILL)
        except Exception:
            pass
        os._exit(3)


def origin_of(u):
    p = urlparse(u)
    return f"{p.scheme}://{p.netloc}"


def host_of(u):
    try:
        return (urlparse(u).hostname or "").lower()
    except Exception:
        return ""


def build_proxy_dict(proxy_url):
    s = (proxy_url or "").strip()
    if not s:
        return None
    if "://" not in s:
        s = "http://" + s
    u = urlparse(s)
    host = u.hostname or ""
    if ":" in host and not host.startswith("["):
        host_fmt = f"[{host}]"
    else:
        host_fmt = host
    server = f"{u.scheme or 'http'}://{host_fmt}"
    if u.port:
        server = f"{server}:{u.port}"
    d = {"server": server}
    if u.username is not None:
        d["username"] = unquote(u.username)
    if u.password is not None:
        d["password"] = unquote(u.password)
    return d


def classify_page_state(status, title, html):
    """识别页面状态：ok / challenge / ip_block / waf_block（避免把普通页面内嵌 Turnstile 登录框误判为挑战页）。"""
    t = (title or "").strip().lower()
    hl = (html or "").lower()
    has_platform = "/cdn-cgi/challenge-platform/" in hl
    has_cf_opt = "window._cf_chl_opt" in hl or "__cf_chl_opt" in hl

    # IP / ASN 级封禁（非 JS 挑战）
    if any(code in hl for code in ("error code: 1005", "error code: 1006", "error code: 1007")):
        return {"state": "ip_block", "kind": "ip_block"}

    # 交互式 JS / Managed / Turnstile 挑战中间页
    if has_cf_opt:
        return {"state": "challenge", "kind": "managed_challenge"}
    if has_platform and ("cf-chl-" in hl or "just a moment" in t or "challenge-error-text" in hl or "turnstile" in hl):
        if "jschl" in hl or "js-challenge" in hl:
            return {"state": "challenge", "kind": "js_challenge"}
        return {"state": "challenge", "kind": "managed_challenge"}
    if t.startswith("just a moment") or "checking your browser before accessing" in t:
        return {"state": "challenge", "kind": "js_challenge"}
    if ("请稍候" in t or "請稍候" in t) and "cloudflare" in hl:
        return {"state": "challenge", "kind": "js_challenge"}

    if "error code: 1015" in hl:
        return {"state": "waf_block", "kind": "rate_limited"}
    if "error code: 1020" in hl or "sorry, you have been blocked" in hl or "attention required! | cloudflare" in t:
        return {"state": "waf_block", "kind": "waf_block"}
    _ = status
    return {"state": "ok", "kind": None}


def page_title_safe(page):
    try:
        return page.title() or ""
    except Exception:
        return ""


def page_html_safe(page):
    try:
        s = page.content() or ""
        return s if len(s) <= 600000 else s[:600000]
    except Exception:
        return ""


def scope_call(scope_check_url, u, counter):
    if not scope_check_url:
        return True
    body = json.dumps({"url": u}).encode("utf-8")
    req = urllib.request.Request(
        scope_check_url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    # 显式不走任何代理环境变量，避免本地回调被代理拦截
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=6) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
            return bool(data.get("allow"))
    except Exception:
        counter[0] += 1
        return False


def make_route_handler(scope_check_url, blocked_counter):
    def on_route(route):
        try:
            u = route.request.url
        except Exception:
            route.continue_()
            return
        try:
            if u.startswith("data:") or u.startswith("blob:") or u.startswith("about:"):
                route.continue_()
                return
            if not (u.startswith("http://") or u.startswith("https://")):
                blocked_counter[0] += 1
                route.abort()
                return
            h = host_of(u)
            # Cloudflare 自有挑战/Turnstile 编排域名：浏览器过挑战必需，且非目标资产
            if h == "challenges.cloudflare.com" or h.endswith(".challenges.cloudflare.com"):
                route.continue_()
                return
            if scope_call(scope_check_url, u, [0]):
                route.continue_()
            else:
                blocked_counter[0] += 1
                route.abort()
        except Exception:
            try:
                route.abort()
            except Exception:
                pass

    return on_route


def try_click_turnstile(page):
    selectors = [
        'iframe[src*="challenges.cloudflare.com"]',
        'iframe[src*="turnstile"]',
        ".cf-turnstile iframe",
        "#cf-chl-widget iframe",
    ]
    els = []
    for sel in selectors:
        try:
            els = page.query_selector_all(sel)
        except Exception:
            els = []
        if els:
            break
    for el in els:
        try:
            bb = el.bounding_box()
            if not bb or bb.get("width", 0) < 40 or bb.get("height", 0) < 20:
                continue
            cx = bb["x"] + min(32.0, bb["width"] * 0.15)
            cy = bb["y"] + bb["height"] / 2.0
            # Camoufox humanize=True 会把 mouse 移动/点击拟人化
            page.mouse.move(max(1.0, cx - 45.0), max(1.0, cy - 16.0))
            page.mouse.click(cx, cy)
            return True
        except Exception:
            continue
    return False


def find_chromium_executable():
    import shutil

    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome"):
        p = shutil.which(name)
        if p:
            return p
    cands = [
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/opt/google/chrome/chrome",
    ]
    for root in (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMFILES(X86)")):
        if root:
            cands.append(os.path.join(root, "Google", "Chrome", "Application", "chrome.exe"))
            cands.append(os.path.join(root, "Microsoft", "Edge", "Application", "msedge.exe"))
    for c in cands:
        if os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def launch_camoufox(p, cfg, proxy_dict, fallback_sandbox_off=False):
    try:
        from camoucat.sync_api import NewBrowser
    except ImportError:
        from camoufox.sync_api import NewBrowser

    os_name = cfg.get("os_name") or ("linux" if sys.platform.startswith("linux") else ("darwin" if sys.platform == "darwin" else "windows"))
    headless = cfg.get("headless", True)
    env_extra = {"MOZ_DISABLE_CONTENT_SANDBOX": "1"} if fallback_sandbox_off else None
    kwargs = dict(
        headless=headless,
        persistent_context=False,
        telemetry=False,
        os=os_name,
        locale=cfg.get("locale") or "en-US",
        block_webrtc=True,
        block_images=False,
        block_webgl=False,
        disable_coop=True,
        humanize=True,
    )
    if proxy_dict:
        kwargs["proxy"] = proxy_dict
    if env_extra:
        kwargs["env"] = env_extra
    # 显式解析已安装二进制（download_if_missing=False），绝不在用户请求内触发 1GB+ 同步下载；
    # 浏览器预下载由部署步骤或后台预热任务负责，未就绪时立即回退 Chromium。
    try:
        from camoucat.pkgman import camoucat_path, launch_path

        exe = launch_path(camoucat_path(download_if_missing=False))
        if not os.path.isfile(exe):
            raise RuntimeError(f"camoucat binary missing at {exe}")
        kwargs["executable_path"] = exe
    except ImportError:
        pass
    browser = NewBrowser(p, **kwargs)
    return browser, "camoufox"


def launch_chromium(p, cfg, proxy_dict):
    from playwright.sync_api import Error as _PwErr  # noqa: F401 - 确保 playwright 驱动已就绪

    _ = _PwErr
    exe = find_chromium_executable()
    args = [
        "--no-sandbox",
        "--disable-blink-features=AutomationControlled",
        "--disable-dev-shm-usage",
        "--disable-features=AutomationControlled",
    ]
    kwargs = dict(
        headless=True,
        args=args,
        ignore_default_args=["--enable-automation"],
        proxy=proxy_dict,
    )
    if exe:
        kwargs["executable_path"] = exe
    browser = p.chromium.launch(**kwargs)
    return browser, "chromium-playwright"


def filter_cookies_for_hosts(cookies, hosts):
    hl = [h.lower() for h in hosts if h]
    out = []
    for c in cookies or []:
        try:
            name = c.get("name")
            val = c.get("value", "")
            dom = str(c.get("domain") or "").lstrip(".").lower()
            if not name:
                continue
            if not dom or any(h == dom or h.endswith("." + dom) for h in hl):
                out.append([str(name), str(val)])
        except Exception:
            continue
    return out


def fetch_cookies_safe(ctx, urls):
    try:
        return ctx.cookies(urls)
    except Exception:
        try:
            return ctx.cookies()
        except Exception:
            return []


def extract_ua_safe(page):
    try:
        ua = page.evaluate("() => navigator.userAgent")
        return str(ua or "")
    except Exception:
        return ""


def run_main(cfg):
    from playwright.sync_api import sync_playwright

    url = str(cfg["url"])
    engine = (cfg.get("engine") or "camoufox").strip().lower()
    allow_fallback = cfg.get("allow_chromium_fallback", True)
    proxy_dict = build_proxy_dict(cfg.get("proxy"))
    timeout_s = max(10, min(int(cfg.get("timeout_s") or 35), 90))
    challenge_wait_s = max(0, min(int(cfg.get("challenge_wait_s") or 25), 60))
    settle_ms = max(0, min(int(cfg.get("settle_ms") or 1500), 10000))
    screenshot = bool(cfg.get("screenshot", False))
    screenshot_path = cfg.get("screenshot_path") or ""
    locale = cfg.get("locale") or "en-US"
    scope_check_url = cfg.get("scope_check_url") or ""
    seed_cookies = cfg.get("seed_cookies") or []
    extra_headers = cfg.get("extra_headers") or []

    started = time.time()
    origin_base = origin_of(url)
    hosts_to_match = [host_of(url)]
    out = {
        "ok": False,
        "engine": engine,
        "final_url": url,
        "title": "",
        "status_code": 0,
        "user_agent": "",
        "cookies": [],
        "cf_clearance": False,
        "challenge_detected": False,
        "challenge_solved": False,
        "challenge_kind": None,
        "ip_block": False,
        "proxy_error": False,
        "dom": "",
        "dom_len": 0,
        "screenshot_path": None,
        "screenshot_ok": False,
        "click_attempts": 0,
        "blocked_out_of_scope": 0,
        "elapsed_ms": 0,
        "error": None,
        "camoufox_error": None,
    }

    blocked_counter = [0]
    pw = sync_playwright()
    p = pw.__enter__()
    browser = None
    try:
        browser = None
        camoufox_err = None
        if engine == "camoufox":
            try:
                browser, used_engine = launch_camoufox(p, cfg, proxy_dict, fallback_sandbox_off=False)
            except Exception as e1:
                camoufox_err = f"{type(e1).__name__}: {str(e1)[:240]}"
                # 沙箱/AppArmor 受限环境下关闭内容沙箱重试一次（仅进程级 env，不改系统全局策略）
                try:
                    browser, used_engine = launch_camoufox(p, cfg, proxy_dict, fallback_sandbox_off=True)
                except Exception as e2:
                    browser = None
                    camoufox_err = f"{camoufox_err} | retry: {type(e2).__name__}: {str(e2)[:200]}"

        if browser is None:
            if engine == "chromium" or allow_fallback:
                try:
                    browser, used_engine = launch_chromium(p, cfg, proxy_dict)
                except Exception as e3:
                    out["error"] = f"Camoufox/Chromium 均启动失败: camoufox={camoufox_err or '未尝试'}; chromium={type(e3).__name__}: {str(e3)[:240]}"
                    out["camoufox_error"] = camoufox_err
                    return out
            else:
                out["error"] = f"Camoufox 启动失败: {camoufox_err}"
                out["camoufox_error"] = camoufox_err
                return out

        out["engine"] = used_engine
        if camoufox_err and used_engine != "camoufox":
            out["camoufox_error"] = camoufox_err

        try:
            ctx = browser.new_context(no_viewport=True, ignore_https_errors=True, locale=locale)
        except Exception:
            ctx = browser.new_context(ignore_https_errors=True)

        try:
            ctx.route("**/*", make_route_handler(scope_check_url, blocked_counter))
        except Exception:
            pass

        # 播种 Cookie（通过 url 字段让浏览器按目标域正确归属 domain/path）
        for item in seed_cookies:
            try:
                pair = list(item)
                if len(pair) < 2 or not pair[0]:
                    continue
                ctx.add_cookies([{"name": str(pair[0]), "value": str(pair[1]), "url": origin_base + "/"}])
            except Exception:
                continue

        # 仅允许业务自定义头，禁止覆盖浏览器原生 UA / Client Hints / Sec-Fetch-* / Host / Cookie 等指纹与协议头
        hdrs = {}
        for pair in extra_headers:
            try:
                k = str(pair[0]).strip()
                v = str(pair[1])
                lk = k.lower()
                if lk in ("user-agent", "host", "cookie", "connection", "content-length", "upgrade", "priority", "origin", "referer", "accept-encoding", "accept", "accept-language"):
                    continue
                if lk.startswith("sec-") or lk.startswith("sec-ch-"):
                    continue
                hdrs[k] = v
            except Exception:
                continue

        page = ctx.new_page()
        if hdrs:
            try:
                page.set_extra_http_headers(hdrs)
            except Exception:
                pass

        status_code = 0
        doc_status = [0]

        def on_response(resp):
            try:
                req = resp.request
                if getattr(req, "resource_type", "") == "document":
                    doc_status[0] = int(resp.status)
            except Exception:
                pass

        try:
            page.on("response", on_response)
        except Exception:
            pass

        proxy_err = False
        try:
            resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout_s * 1000)
            if resp is not None and hasattr(resp, "status"):
                try:
                    status_code = int(resp.status)
                    doc_status[0] = status_code
                except Exception:
                    status_code = 0
        except Exception as nav_e:
            msg = f"{type(nav_e).__name__}: {str(nav_e)[:300]}"
            low_msg = msg.lower()
            if any(k in low_msg for k in ("proxy", "err_tunnel", "err_proxy", "ns_error_proxy", "407")):
                proxy_err = True
                out["proxy_error"] = True
            # 超时/部分导航中断时，只要浏览器已加载挑战页或 DOM，仍进入挑战处理循环
            out["error"] = msg if proxy_err else None

        if proxy_err:
            out["cookies"] = filter_cookies_for_hosts(fetch_cookies_safe(ctx, [origin_base + "/"]), hosts_to_match)
            out["elapsed_ms"] = int((time.time() - started) * 1000)
            return out

        if settle_ms > 0:
            try:
                page.wait_for_timeout(settle_ms)
            except Exception:
                pass

        st_info = classify_page_state(status_code, page_title_safe(page), page_html_safe(page))
        challenge_detected = st_info["state"] == "challenge"
        ip_block = st_info["state"] == "ip_block"
        out["challenge_detected"] = challenge_detected
        out["ip_block"] = ip_block
        out["challenge_kind"] = st_info["kind"]

        click_attempts = 0
        last_click_ts = 0.0
        deadline = time.time() + challenge_wait_s
        final_kind = st_info["kind"]

        while st_info["state"] == "challenge" and time.time() < deadline and challenge_wait_s > 0:
            try:
                page.wait_for_timeout(1500)
            except Exception:
                time.sleep(1.5)
            st_info = classify_page_state(status_code, page_title_safe(page), page_html_safe(page))
            final_kind = st_info["kind"] or final_kind
            if st_info["state"] != "challenge":
                break
            now_ts = time.time()
            if now_ts - last_click_ts >= 3.5 and click_attempts < 4 and (deadline - now_ts) > 2.0:
                if try_click_turnstile(page):
                    click_attempts += 1
                    out["click_attempts"] = click_attempts
                last_click_ts = now_ts

        if st_info["state"] == "challenge":
            out["ip_block"] = False
            out["challenge_kind"] = final_kind or st_info["kind"]
        else:
            out["challenge_solved"] = challenge_detected
            out["ip_block"] = st_info["state"] == "ip_block"
            out["challenge_kind"] = st_info["kind"] or out["challenge_kind"]

        final_url = url
        try:
            final_url = page.url or url
        except Exception:
            pass
        fhost = host_of(final_url)
        if fhost and fhost not in hosts_to_match:
            hosts_to_match.append(fhost)
        fetch_urls = []
        for uu in (origin_base + "/", origin_of(final_url) + "/"):
            if uu not in fetch_urls:
                fetch_urls.append(uu)

        cookies_pairs = filter_cookies_for_hosts(fetch_cookies_safe(ctx, fetch_urls), hosts_to_match)
        dom = page_html_safe(page)
        title = page_title_safe(page)
        ua = extract_ua_safe(page)

        # 记录最终主文档状态（若挑战通过后浏览器又触发了主文档导航，页面 cookies/标题/DOM 已是新页面）
        out["final_url"] = final_url
        out["title"] = title
        out["status_code"] = int(doc_status[0] or status_code or 200)
        out["user_agent"] = ua
        out["cookies"] = cookies_pairs
        out["cf_clearance"] = any(k == "cf_clearance" and v for k, v in cookies_pairs)
        out["dom"] = dom
        out["dom_len"] = len(dom)
        out["blocked_out_of_scope"] = int(blocked_counter[0])
        if not out["proxy_error"]:
            out["error"] = None
            out["ok"] = True

        if screenshot and screenshot_path:
            try:
                parent = os.path.dirname(os.path.abspath(screenshot_path))
                os.makedirs(parent, exist_ok=True)
                page.screenshot(path=screenshot_path, full_page=False, timeout=15000)
                if os.path.isfile(screenshot_path) and os.path.getsize(screenshot_path) > 0:
                    out["screenshot_path"] = screenshot_path
                    out["screenshot_ok"] = True
            except Exception as se:
                out["screenshot_ok"] = False
                out["screenshot_error"] = f"{type(se).__name__}: {str(se)[:160]}"

        out["elapsed_ms"] = int((time.time() - started) * 1000)
        return out
    except Exception as e:
        out["error"] = f"浏览器执行异常: {type(e).__name__}: {str(e)[:300]}"
        out["elapsed_ms"] = int((time.time() - started) * 1000)
        return out
    finally:
        try:
            if browser is not None:
                browser.close()
        except Exception:
            pass
        try:
            pw.__exit__(None, None, None)
        except Exception:
            pass


def main():
    cfg = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    result_path = cfg.get("result_path") or os.path.join(
        os.environ.get("TEMP") or os.environ.get("TMPDIR") or "/tmp",
        f"camoufox-result-{os.getpid()}.json",
    )
    box = StateBox(result_path)
    box.payload = {"ok": False, "error": "browser exited unexpectedly before producing result"}
    budget = max(60, int(cfg.get("timeout_s") or 35) + int(cfg.get("challenge_wait_s") or 25) + 55)
    t = threading.Thread(target=watchdog_loop, args=(box, budget), daemon=True)
    t.start()
    try:
        res = run_main(cfg)
        box.payload = res
    except Exception as e:
        box.payload = {"ok": False, "error": f"{type(e).__name__}: {str(e)[:300]}"}
    emit_and_exit(box, 0)


if __name__ == "__main__":
    main()
