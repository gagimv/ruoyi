# iPhone Safari 原生 HTTP 桥：由 ruoyi-harness 通过 `python -c <this file>` 调用。
# stdin 输入 JSON：{method, url, headers: [[k,v],...], body: str|null, timeout: int, proxy: str|null}
# stdout 输出：<compact JSON status/headers>\n<raw response bytes>，二进制响应不经过 UTF-8 转码。
import json
import sys
from urllib.parse import urlparse

IPHONE_SAFARI_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1"
)
SAFARI_NAV_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
SAFARI_ACCEPT_LANGUAGE = "en-US,en;q=0.9"

# 逐跳/协议层头（HTTP/2 禁止 Connection/Upgrade；h2c 的 HTTP2-Settings 不应由 Safari 发出）
_HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-connection",
    "upgrade",
    "http2-settings",
    "te",
}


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

    custom["user-agent"] = ua
    if "accept-language" not in custom:
        custom["accept-language"] = SAFARI_ACCEPT_LANGUAGE
    _ = has_body
    return custom


def main() -> None:
    spec = json.loads(sys.stdin.buffer.read().decode("utf-8"))

    from curl_cffi import requests
    from curl_cffi.const import CurlHttpVersion

    method = str(spec.get("method") or "GET").upper()
    url = str(spec["url"])
    body = spec.get("body")
    data = body.encode("utf-8") if body is not None else None
    headers = build_safari_headers(url, method, spec.get("headers"), body)

    proxy = (spec.get("proxy") or "").strip() or None
    timeout = max(1, min(int(spec.get("timeout") or 15), 120))

    resp = requests.request(
        method=method,
        url=url,
        data=data,
        headers=headers,
        impersonate="safari270_ios",
        default_headers=True,
        # HTTPS 保持 Safari h2（JA4 与 Akamai 指纹不变）；HTTP 明文走纯 HTTP/1.1，绝不发 h2c 升级头。
        http_version=CurlHttpVersion.V2TLS,
        timeout=timeout,
        allow_redirects=False,
        verify=False,
        proxy=proxy,
    )
    headers_out = [[k, v] for k, v in resp.headers.multi_items()]
    meta = json.dumps({"status": int(resp.status_code), "headers": headers_out}, separators=(",", ":")).encode("utf-8")
    out = sys.stdout.buffer
    out.write(meta + b"\n" + bytes(resp.content))
    out.flush()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001 - 通过退出码与 stderr 通知上层回退
        print(f"safari_bridge error: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(2)
