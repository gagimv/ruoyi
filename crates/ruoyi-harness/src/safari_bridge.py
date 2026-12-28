# iPhone Safari 原生 HTTP 桥：由 ruoyi-harness 通过 `python -c <this file>` 调用。
# stdin 输入 JSON：{method, url, headers: [[k,v],...], body: str|null, timeout: int, proxy: str|null}
# stdout 输出：<compact JSON status/headers>\n<raw response bytes>，二进制响应不经过 UTF-8 转码。
import json
import sys

IPHONE_SAFARI_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1"
)


def main() -> None:
    spec = json.loads(sys.stdin.buffer.read().decode("utf-8"))

    # 让 curl_cffi 内置的 safari270_ios 默认头（含 Sec-Fetch-*、priority、Upgrade-Insecure-Requests、
    # 以及 HTTP/2 伪头顺序）生效；调用方显式指定的非通用头再合并覆盖，并清除 Chromium Client Hints。
    custom = {}
    for k, v in spec.get("headers") or []:
        lk = str(k).strip().lower()
        if not lk or lk == "user-agent" or lk.startswith("sec-ch-ua"):
            continue
        if lk == "accept" and str(v).strip() == "*/*":
            continue
        custom[str(k)] = str(v)
    custom["User-Agent"] = IPHONE_SAFARI_UA

    from curl_cffi import requests

    body = spec.get("body")
    data = body.encode("utf-8") if body is not None else None
    proxy = (spec.get("proxy") or "").strip() or None
    timeout = max(1, min(int(spec.get("timeout") or 15), 120))

    resp = requests.request(
        method=str(spec.get("method") or "GET").upper(),
        url=str(spec["url"]),
        data=data,
        headers=custom,
        impersonate="safari270_ios",
        default_headers=True,
        timeout=timeout,
        allow_redirects=False,
        verify=False,
        proxy=proxy,
    )
    headers = [[k, v] for k, v in resp.headers.multi_items()]
    meta = json.dumps({"status": int(resp.status_code), "headers": headers}, separators=(",", ":")).encode("utf-8")
    out = sys.stdout.buffer
    out.write(meta + b"\n" + bytes(resp.content))
    out.flush()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001 - 通过退出码与 stderr 通知上层回退
        print(f"safari_bridge error: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(2)
