# 浏览器原生 TLS/HTTP 桥（默认 iPhone Safari 27，支持多浏览器档案轮换）：由 ruoyi-harness 通过 `python -c <this file>` 调用。
# stdin 输入 JSON：{method, url, headers: [[k,v],...], body: str|null, timeout: int, proxy: str|null, impersonate?: str, ua?: str|null}
# stdout 输出：<compact JSON status/headers/http_version>\n<raw response bytes>，二进制响应不经过 UTF-8 转码。
import json
import re
import sys
from urllib.parse import urlparse

IPHONE_SAFARI_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1"
)
SAFARI_NAV_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
SAFARI_ACCEPT_LANGUAGE = "en-US,en;q=0.9"

# 逐跳/协议层头（HTTP/2 禁止 Connection/Upgrade；h2c 的 HTTP2-Settings 不应由浏览器发出）
_HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-connection",
    "upgrade",
    "http2-settings",
    "te",
}

_ALLOWED_IMPERSONATE = {
    "safari270_ios", "safari270", "safari260_ios", "safari260", "safari184_ios", "safari184",
    "chrome146", "chrome145", "chrome142", "chrome136", "chrome133a", "chrome131", "chrome124",
    "chrome131_android",
    "firefox160", "firefox155", "firefox154", "firefox153", "firefox147", "firefox144", "firefox135",
}


def _impersonate_target(raw):
    imp = str(raw or "safari270_ios").strip()
    allowed = set(_ALLOWED_IMPERSONATE)
    try:
        from curl_cffi.requests.impersonate import BrowserType

        allowed |= {b.value for b in BrowserType}
    except Exception:
        pass
    return imp if imp in allowed else "safari270_ios"


def profile_family(impersonate):
    s = (impersonate or "").lower()
    if s.startswith("chrome") or s.startswith("edge"):
        return "chrome"
    if s.startswith("firefox") or s.startswith("tor"):
        return "firefox"
    return "safari"


def _base_fields(url, method, headers):
    m = (method or "GET").upper()
    content_type = ""
    referer = ""
    is_xrw = False
    for k, v in headers or []:
        lk = str(k).strip().lower()
        if not lk:
            continue
        val = str(v)
        if lk == "content-type":
            content_type = val.split(";")[0].strip().lower()
        elif lk == "referer":
            referer = val
        elif lk == "x-requested-with":
            is_xrw = True

    is_form_nav = m == "POST" and content_type == "application/x-www-form-urlencoded"
    is_fetch = (m not in ("GET", "HEAD") and not is_form_nav) or is_xrw

    u = urlparse(url)
    origin = f"{u.scheme}://{u.netloc}" if u.scheme and u.netloc else ""
    target_key = (u.scheme.lower(), u.netloc.lower())
    if referer:
        r = urlparse(referer)
        site = "same-origin" if (r.scheme.lower(), r.netloc.lower()) == target_key else "cross-site"
    elif is_fetch or is_form_nav:
        site = "same-origin"
    else:
        site = "none"
    return m, content_type, origin, site, is_form_nav, is_fetch


def build_safari_headers(url, method, headers, body=None, ua=IPHONE_SAFARI_UA):
    """按 iOS Safari 27 真实导航 / fetch(XHR) 行为生成覆盖头（值为 None 表示删除内置默认头）。"""
    m = (method or "GET").upper()
    custom = {}
    content_type = ""
    referer = ""
    is_xrw = False

    for k, v in headers or []:
        lk = str(k).strip().lower()
        if not lk:
            continue
        val = str(v)
        if lk in ("user-agent", "priority", "upgrade-insecure-requests") or lk in _HOP_BY_HOP:
            continue
        if lk.startswith("sec-ch-ua") or lk == "sec-fetch-user" or lk.startswith("sec-fetch-"):
            continue
        if lk == "accept" and val.strip() == "*/*":
            continue
        if lk == "content-type":
            content_type = val.split(";")[0].strip().lower()
        elif lk == "referer":
            referer = val
        elif lk == "x-requested-with":
            is_xrw = True
        custom[lk] = val

    is_form_nav = m == "POST" and content_type == "application/x-www-form-urlencoded"
    has_body = body is not None and body != ""
    is_fetch = (m not in ("GET", "HEAD") and not is_form_nav) or is_xrw

    u = urlparse(url)
    origin = f"{u.scheme}://{u.netloc}" if u.scheme and u.netloc else ""
    target_key = (u.scheme.lower(), u.netloc.lower())
    if referer:
        r = urlparse(referer)
        site = (
            "same-origin"
            if (r.scheme.lower(), r.netloc.lower()) == target_key
            else "cross-site"
        )
    elif is_fetch or is_form_nav:
        site = "same-origin"
    else:
        site = "none"

    if is_fetch:
        custom["sec-fetch-dest"] = "empty"
        custom["sec-fetch-mode"] = "cors"
        custom["sec-fetch-site"] = site
        custom["upgrade-insecure-requests"] = None
        custom["priority"] = None
        if "accept" not in custom:
            custom["accept"] = "*/*"
        if m not in ("GET", "HEAD") and origin and "origin" not in custom:
            custom["origin"] = origin
    else:
        custom["sec-fetch-dest"] = "document"
        custom["sec-fetch-mode"] = "navigate"
        custom["sec-fetch-site"] = site
        custom["upgrade-insecure-requests"] = "1"
        # priority 保持 curl_cffi safari270_ios 原生默认（h2 下为 u=0, i）
        if "accept" not in custom:
            custom["accept"] = SAFARI_NAV_ACCEPT

    custom["user-agent"] = ua or IPHONE_SAFARI_UA
    if "accept-language" not in custom:
        custom["accept-language"] = SAFARI_ACCEPT_LANGUAGE
    _ = has_body
    return custom


def build_chrome_headers(url, method, headers, body=None, ua=None):
    """Chrome 原生档案头：Client Hints 与 UA 同版本/平台，fetch 去掉 UIR/sec-fetch-user，保留原生头序。"""
    m, content_type, origin, site, is_form_nav, is_fetch = _base_fields(url, method, headers)
    custom = {}
    has_non_generic_accept = False
    for k, v in headers or []:
        lk = str(k).strip().lower()
        if not lk:
            continue
        val = str(v)
        # UA 与 sec-ch-ua* 统一由目标档案原生默认提供，避免 Safari UA / 跨版本 UA 与 TLS JA4 不一致
        if lk == "user-agent" or lk.startswith("sec-ch-ua"):
            continue
        if lk in ("upgrade-insecure-requests", "sec-fetch-user", "priority") or lk in _HOP_BY_HOP:
            continue
        if lk.startswith("sec-fetch-"):
            continue
        if lk == "accept":
            if val.strip() == "*/*":
                continue
            has_non_generic_accept = True
        custom[lk] = val

    if ua:
        custom["user-agent"] = ua
        mver = re.search(r"Chrome/(\d+)", ua)
        if mver:
            ver = mver.group(1)
            custom["sec-ch-ua"] = f'"Chromium";v="{ver}", "Google Chrome";v="{ver}", "Not_A Brand";v="99"'
        ul = ua.lower()
        if "android" in ul or "mobile" in ul:
            custom["sec-ch-ua-mobile"] = "?1"
        else:
            custom["sec-ch-ua-mobile"] = "?0"
        if "windows" in ul:
            plat = '"Windows"'
        elif "mac os" in ul or "macintosh" in ul:
            plat = '"macOS"'
        elif "android" in ul:
            plat = '"Android"'
        elif "iphone" in ul or "ipad" in ul:
            plat = '"iOS"'
        else:
            plat = '"Linux"'
        custom["sec-ch-ua-platform"] = plat

    if is_fetch:
        custom["sec-fetch-dest"] = "empty"
        custom["sec-fetch-mode"] = "cors"
        custom["sec-fetch-site"] = site
        custom["upgrade-insecure-requests"] = None
        custom["sec-fetch-user"] = None
        # Chrome fetch/XHR 默认优先级 u=1（覆盖已有 native priority 值以保持原生位置）
        custom["priority"] = "u=1"
        if "accept" not in custom:
            custom["accept"] = "*/*"
        if m not in ("GET", "HEAD") and origin and "origin" not in custom:
            custom["origin"] = origin
    else:
        custom["sec-fetch-dest"] = "document"
        custom["sec-fetch-mode"] = "navigate"
        custom["sec-fetch-site"] = "same-origin" if (is_form_nav and site == "same-origin") else ("same-origin" if is_form_nav and not site else site)
        custom["upgrade-insecure-requests"] = "1"
        custom["sec-fetch-user"] = "?1"
        # 导航 Accept 保持 curl_cffi 原生 Chrome HTML Accept（除非调用方给了非 */* 的具体 Accept）
        _ = has_non_generic_accept
        _ = content_type
    return custom


def build_firefox_headers(url, method, headers, body=None, ua=None):
    """Firefox 原生档案头：无 sec-ch-ua，保留 TE: trailers 与原生头序；fetch 去掉 UIR/sec-fetch-user。"""
    m, content_type, origin, site, is_form_nav, is_fetch = _base_fields(url, method, headers)
    custom = {}
    for k, v in headers or []:
        lk = str(k).strip().lower()
        if not lk:
            continue
        val = str(v)
        if lk == "user-agent" or lk.startswith("sec-ch-ua"):
            continue
        # 不覆盖 native priority 与 native te；去掉调用方显式带的 h2 禁用逐跳头
        if lk in ("priority", "upgrade-insecure-requests", "sec-fetch-user"):
            continue
        if lk in _HOP_BY_HOP:
            continue
        if lk.startswith("sec-fetch-"):
            continue
        if lk == "accept" and val.strip() == "*/*":
            continue
        custom[lk] = val

    # 显式清除任何可能的 Client Hints（Firefox 从不发 sec-ch-ua）
    custom["sec-ch-ua"] = None
    custom["sec-ch-ua-mobile"] = None
    custom["sec-ch-ua-platform"] = None

    if ua:
        custom["user-agent"] = ua

    if is_fetch:
        custom["sec-fetch-dest"] = "empty"
        custom["sec-fetch-mode"] = "cors"
        custom["sec-fetch-site"] = site
        custom["upgrade-insecure-requests"] = None
        custom["sec-fetch-user"] = None
        custom["priority"] = "u=4"
        if "accept" not in custom:
            custom["accept"] = "*/*"
        if m not in ("GET", "HEAD") and origin and "origin" not in custom:
            custom["origin"] = origin
    else:
        custom["sec-fetch-dest"] = "document"
        custom["sec-fetch-mode"] = "navigate"
        custom["sec-fetch-site"] = site
        custom["upgrade-insecure-requests"] = "1"
        custom["sec-fetch-user"] = "?1"
        # priority 与 Accept 保持 Firefox 原生默认
    _ = is_form_nav
    _ = content_type
    return custom


_AI_MARKER_EXACT = frozenset({
    "anthropic-beta", "x-stainless-organization", "anthropic-client",
    "openai-beta", "originator", "openai-organization", "openai-project",
    "codex", "x-codex-client", "x-codex-version", "x-originator", "x-ai-client",
    "chatgpt-account-id", "x-openai-client", "oai-client",
})


def _is_ai_marker_header(name):
    lk = str(name or "").strip().lower()
    if lk in _AI_MARKER_EXACT:
        return True
    return lk.startswith("x-stainless-") or lk.startswith("x-codex-")


def _strip_ai_marker_headers(headers):
    """非 LLM 目标流量默认剥离 AI 客户端/SDK 私有标记头，避免暴露 Agent 血统（不影响 LLM 直连通道）。"""
    if not headers:
        return headers
    out = []
    for kv in headers:
        try:
            k, _v = kv
        except Exception:
            out.append(kv)
            continue
        if not _is_ai_marker_header(k):
            out.append(kv)
    return out


def build_profile_headers(impersonate, url, method, headers, body=None, ua=None):
    headers = _strip_ai_marker_headers(headers)
    fam = profile_family(impersonate)
    if fam == "chrome":
        return build_chrome_headers(url, method, headers, body, ua=ua)
    if fam == "firefox":
        return build_firefox_headers(url, method, headers, body, ua=ua)
    # Safari 档案：仅当调用方没有显式传非 Safari UA 时使用 Safari UA
    safari_ua = ua or IPHONE_SAFARI_UA
    return build_safari_headers(url, method, headers, body, ua=safari_ua)


def main() -> None:
    spec = json.loads(sys.stdin.buffer.read().decode("utf-8"))

    from curl_cffi import requests
    from curl_cffi.const import CurlHttpVersion

    method = str(spec.get("method") or "GET").upper()
    url = str(spec["url"])
    body = spec.get("body")
    data = body.encode("utf-8") if body is not None else None
    raw_imp = str(spec.get("impersonate") or "safari270_ios").strip()
    # random 档：每次子进程调用独立生成一套 TLS/JA3/JA4/Akamai/UA，UA 与浏览器族请求头严格对齐。
    is_random_fp = bool(spec.get("random_fp")) or raw_imp in ("random", "random_browser")
    ja3_override = None
    akamai_override = None
    random_extra_fp = None
    if is_random_fp:
        fp_spec = gen_random_fp_profile()
        impersonate = fp_spec["impersonate"]
        ua = fp_spec["ua"]
        ja3_override = fp_spec["ja3"]
        # akamai 会把 CurlOpt.HTTP_VERSION 强制改成 V2_0（h2c 风险），因此明文 HTTP 绝不传 akamai。
        akamai_override = fp_spec["akamai"] if url.lower().startswith("https://") else None
        random_extra_fp = dict(fp_spec["extra_fp"])
    else:
        impersonate = _impersonate_target(raw_imp)
        ua = spec.get("ua")
        ua = str(ua) if ua else None
    headers = build_profile_headers(impersonate, url, method, spec.get("headers"), body, ua=ua)

    proxy = (spec.get("proxy") or "").strip() or None
    timeout = max(1, min(int(spec.get("timeout") or 15), 120))

    firefox_header_order = (
        "user-agent,accept,accept-language,accept-encoding,content-type,cookie,origin,referer,"
        "upgrade-insecure-requests,sec-fetch-dest,sec-fetch-mode,sec-fetch-site,sec-fetch-user,priority,te"
    )
    kwargs = {}
    if is_random_fp:
        kwargs["extra_fp"] = random_extra_fp
        if profile_family(impersonate) == "firefox":
            # 合并 Firefox 原生头序，不能整体覆盖 random_extra_fp 中的签名算法/GREASE 配置
            kwargs["extra_fp"]["header_order"] = firefox_header_order
        if ja3_override:
            kwargs["ja3"] = ja3_override
        if akamai_override:
            kwargs["akamai"] = akamai_override
    elif profile_family(impersonate) == "firefox":
        # curl_cffi firefox 原生档案部分头在 Python 侧补尾；显式 header_order 锁定真实 Firefox 线上头序。
        kwargs["extra_fp"] = {"header_order": firefox_header_order}
    resp = requests.request(
        method=method,
        url=url,
        data=data,
        headers=headers,
        impersonate=impersonate,
        default_headers=True,
        # HTTPS 保持目标浏览器原生 h2（JA4 与 Akamai 指纹不变）；HTTP 明文走纯 HTTP/1.1，绝不发 h2c 升级头。
        http_version=CurlHttpVersion.V2TLS,
        timeout=timeout,
        allow_redirects=False,
        verify=False,
        proxy=proxy,
        **kwargs,
    )
    headers_out = [[k, v] for k, v in resp.headers.multi_items()]
    hv = int(getattr(resp, "http_version", 0) or 0)
    actual_ua = next((v for k, v in headers.items() if str(k).lower() == "user-agent"), ua)
    meta = json.dumps(
        {
            "status": int(resp.status_code),
            "headers": headers_out,
            "http_version": hv,
            "impersonate": impersonate,
            "ua": actual_ua,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    out = sys.stdout.buffer
    out.write(meta + b"\n" + bytes(resp.content))
    out.flush()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001 - 通过退出码与 stderr 通知上层回退/换档案
        print(f"safari_bridge error: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(2)
