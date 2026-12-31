//! bash / Python 出站身份 shim（`iphone_safari` 与 `random` 档位下由 `run_bash` / 后台作业挂载到 PATH 与 PYTHONPATH）：
//! - `curl`（shell 启动器）→ 若环境具备 `python3 + curl_cffi`，转交 `safari_curl.py` 走 curl_cffi 浏览器
//!   TLS/JA4、HTTP/2（HTTPS）与纯 HTTP/1.1（HTTP，无 h2c 升级头）及一致浏览器请求头；
//!   `RECON_FP_RANDOM=1`（`random` 档）时每次调用独立随机 impersonate + JA3 + JA4 + Akamai + UA。
//!   遇到不支持解析的高级参数（multipart `-F`、证书 `-E/--cert`、`-K` 配置文件等）在**发送任何请求之前**
//!   以专用退出码 93 退出，由启动器回退到真实 curl（绝不重复发包）。无 `curl_cffi` 的环境直接回退真实 curl。
//! - `sitecustomize.py` → Python 启动期惰性后导入钩子：仅在脚本真正 import `urllib.request` / `requests` /
//!   `httpx` 时挂钩；默认把 `User-Agent` 统一为 iPhone Safari UA，`RECON_FP_RANDOM=1` 时每次请求换随机浏览器 UA。
//!
//! 注意：所有 shim 落盘文件内容与 random 开关无关（开关只通过运行时环境变量 `RECON_FP_RANDOM` 传递），
//! 保证 `prepare_shim_dir` 幂等且并发任务互不踩踏。LLM 渠道进程不挂载此 shim。

use std::path::{Path, PathBuf};

/// 随机指纹生成器（与 `ruoyi-harness` 桥同源，落盘到 `.opsec-shim/fp_random_gen.py` 供 shim 导入）。
pub const FP_RANDOM_GEN_PY: &str = include_str!("../../ruoyi-harness/src/fp_random_gen.py");

/// `safari_curl.py` 参数解析遇到不支持参数时的专用退出码（网络错误绝不使用此码，防重复发包）。
pub const CURL_UNSUPPORTED_EXIT: i32 = 93;

pub const SAFARI_CURL_PY: &str = r##"# Auto-generated Safari curl transport shim (curl_cffi safari270_ios).
import json
import os
import sys
import time
from urllib.parse import urlencode, urlparse

IPHONE_SAFARI_UA = __SAFARI_UA_JSON__
SAFARI_NAV_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
SAFARI_ACCEPT_LANGUAGE = "en-US,en;q=0.9"
CHROME_NAV_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"
FIREFOX_HEADER_ORDER = (
    "user-agent,accept,accept-language,accept-encoding,content-type,cookie,origin,referer,"
    "upgrade-insecure-requests,sec-fetch-dest,sec-fetch-mode,sec-fetch-site,sec-fetch-user,priority,te"
)
RANDOM_FP = os.environ.get("RECON_FP_RANDOM", "") == "1"
UNSUPPORTED = 93

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-connection", "upgrade", "http2-settings", "te",
}

AI_MARKER_HEADERS = frozenset({
    "anthropic-beta", "x-stainless-organization", "anthropic-client",
    "openai-beta", "originator", "openai-organization", "openai-project",
    "codex", "x-codex-client", "x-codex-version", "x-originator", "x-ai-client",
    "chatgpt-account-id", "x-openai-client", "oai-client",
})


def is_ai_marker_header(lk):
    lk = str(lk or "").strip().lower()
    return lk in AI_MARKER_HEADERS or lk.startswith("x-stainless-") or lk.startswith("x-codex-")

VALUE_LONG = {
    "--request": "request", "--header": "header", "--data": "data", "--data-raw": "data",
    "--data-binary": "data-binary", "--data-urlencode": "data", "--data-ascii": "data",
    "--user": "user", "--output": "output", "--dump-header": "dump_header",
    "--cookie": "cookie", "--cookie-jar": "cookie_jar", "--max-time": "max_time",
    "--connect-timeout": "connect_timeout", "--proxy": "proxy", "--write-out": "write_out",
    "--user-agent": "ua", "--referer": "referer", "--max-redirs": "max_redirs", "--resolve": "resolve",
}
FLAG_LONG = {
    "--silent": "silent", "--show-error": "show_error", "--include": "include",
    "--head": "head", "--insecure": "insecure", "--location": "location", "--get": "get",
    "--compressed": "compressed", "--globoff": "globoff", "--fail": "fail",
    "--progress-bar": "progress_bar", "--no-progress-meter": "no_progress_meter", "--verbose": "verbose",
}
VALUE_SHORT = {
    "X": "request", "H": "header", "d": "data", "u": "user", "o": "output", "D": "dump_header",
    "b": "cookie", "c": "cookie_jar", "m": "max_time", "x": "proxy", "w": "write_out",
    "A": "ua", "e": "referer",
}
FLAG_SHORT = {
    "s": "silent", "S": "show_error", "i": "include", "I": "head", "k": "insecure",
    "L": "location", "G": "get", "f": "fail", "g": "globoff", "#": "progress_bar",
    "v": "verbose", "O": "remote_name",
}


class Unsupported(Exception):
    pass


def expand_argv(argv):
    out = []
    positional_only = False
    for a in argv:
        if positional_only:
            out.append(a)
            continue
        if a == "--":
            out.append(a)
            positional_only = True
            continue
        if a.startswith("--"):
            if "=" in a:
                k, v = a.split("=", 1)
                if k in VALUE_LONG:
                    out.extend([k, v])
                    continue
            out.append(a)
            continue
        if a.startswith("-") and len(a) > 1 and a != "-":
            i = 1
            while i < len(a):
                ch = a[i]
                if ch in VALUE_SHORT:
                    rest = a[i + 1:]
                    if rest.startswith("="):
                        rest = rest[1:]
                    out.append("-" + ch)
                    if rest:
                        out.append(rest)
                    break
                if ch in FLAG_SHORT:
                    out.append("-" + ch)
                    i += 1
                    continue
                raise Unsupported(f"unsupported short flag -{ch}")
            continue
        out.append(a)
    return out


def parse_args(raw_argv):
    opts = {
        "headers": [], "datas": [], "urls": [], "resolves": [],
        "cookies": None, "cookie_jar": None, "headers_dump": None, "output": None,
        "request": None, "user": None, "max_time": 60.0, "connect_timeout": None,
        "proxy": None, "write_out": None, "referer": None, "max_redirs": 20,
        "silent": False, "show_error": False, "include": False, "head": False,
        "location": False, "get": False, "fail": False, "remote_name": False, "verbose": False,
    }
    args = expand_argv(raw_argv)
    i = 0
    positional_only = False

    def need_value(idx, flag):
        if idx + 1 >= len(args):
            raise Unsupported(f"missing value for {flag}")
        return args[idx + 1]

    while i < len(args):
        a = args[i]
        if positional_only:
            opts["urls"].append(a)
            i += 1
            continue
        if a == "--":
            positional_only = True
            i += 1
            continue
        key = None
        val = None
        if a.startswith("--"):
            if "=" in a:
                k, val = a.split("=", 1)
                key = VALUE_LONG.get(k)
                if key is None:
                    raise Unsupported(a)
            else:
                key = VALUE_LONG.get(a)
                if key is not None:
                    val = need_value(i, a)
                    i += 1
                elif a in FLAG_LONG:
                    opts[FLAG_LONG[a]] = True
                else:
                    raise Unsupported(a)
        elif a.startswith("-") and len(a) == 2:
            ch = a[1]
            key = VALUE_SHORT.get(ch)
            if key is not None:
                val = need_value(i, a)
                i += 1
            elif ch in FLAG_SHORT:
                opts[FLAG_SHORT[ch]] = True
            else:
                raise Unsupported(a)
        else:
            opts["urls"].append(a)
            i += 1
            continue

        if key is None:
            i += 1
            continue
        if key == "header":
            opts["headers"].append(val)
        elif key in ("data", "data-binary"):
            opts["datas"].append((val, key != "data-binary"))
        elif key == "request":
            opts["request"] = val.upper()
        elif key == "cookie":
            opts["cookies"] = val
        elif key == "cookie_jar":
            opts["cookie_jar"] = val
        elif key == "dump_header":
            opts["headers_dump"] = val
        elif key == "output":
            opts["output"] = val
        elif key == "user":
            opts["user"] = val
        elif key == "max_time":
            try:
                opts["max_time"] = max(1.0, float(val))
            except ValueError:
                pass
        elif key == "connect_timeout":
            try:
                opts["connect_timeout"] = max(1.0, float(val))
            except ValueError:
                pass
        elif key == "proxy":
            opts["proxy"] = val
        elif key == "write_out":
            opts["write_out"] = val
        elif key == "referer":
            opts["referer"] = val
        elif key == "max_redirs":
            try:
                opts["max_redirs"] = max(0, int(val))
            except ValueError:
                pass
        elif key == "resolve":
            opts["resolves"].append(val)
        i += 1

    if not opts["urls"]:
        raise Unsupported("no url provided")
    if len(opts["urls"]) > 1:
        raise Unsupported("multiple urls")
    return opts


def build_headers(url, method, opts, body_present):
    custom = {}
    content_type = ""
    referer = opts.get("referer") or ""
    is_xrw = False
    has_explicit_ct = False

    for h in opts["headers"]:
        if ":" not in h:
            continue
        k, v = h.split(":", 1)
        lk = k.strip().lower()
        val = v.strip()
        if not lk or lk == "content-length" or lk in HOP_BY_HOP or is_ai_marker_header(lk):
            continue
        if lk == "user-agent" or lk == "priority" or lk == "upgrade-insecure-requests":
            continue
        if lk.startswith("sec-ch-ua") or lk == "sec-fetch-user" or lk.startswith("sec-fetch-"):
            continue
        if lk == "accept" and val == "*/*":
            continue
        if lk == "content-type":
            has_explicit_ct = True
            content_type = val.split(";")[0].strip().lower()
        elif lk == "referer":
            referer = val
        elif lk == "x-requested-with":
            is_xrw = True
        custom[lk] = val

    if opts.get("cookies"):
        ck = opts["cookies"]
        if os.path.isfile(ck):
            try:
                lines = []
                with open(ck, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            parts = line.split("\t")
                            if len(parts) >= 7:
                                lines.append(f"{parts[5]}={parts[6]}")
                        elif "=" in line:
                            lines.append(line)
                ck = "; ".join(lines)
            except Exception:
                pass
        if ck and "cookie" not in custom:
            custom["cookie"] = ck
    if referer and "referer" not in custom:
        custom["referer"] = referer

    if opts["datas"] and body_present and not has_explicit_ct:
        custom["content-type"] = "application/x-www-form-urlencoded"
        content_type = "application/x-www-form-urlencoded"

    m = method.upper()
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
        if "accept" not in custom:
            custom["accept"] = SAFARI_NAV_ACCEPT

    custom["user-agent"] = IPHONE_SAFARI_UA
    if "accept-language" not in custom:
        custom["accept-language"] = SAFARI_ACCEPT_LANGUAGE
    return custom


def write_netscape_jar(path, resp):
    try:
        lines = ["# Netscape HTTP Cookie File\n"]
        for k, v in resp.headers.multi_items():
            if k.lower() != "set-cookie":
                continue
            pair = v.split(";", 1)[0]
            if "=" not in pair:
                continue
            name, val = pair.split("=", 1)
            lines.append(f"\tTRUE\t/\tFALSE\t0\t{name.strip()}\t{val.strip()}\n")
        with open(path, "w", encoding="utf-8") as f:
            f.writelines(lines)
    except Exception:
        pass


def format_write_out(tpl, resp, elapsed, url):
    try:
        ctype = resp.headers.get("content-type", "")
    except Exception:
        ctype = ""
    mapping = {
        "http_code": str(resp.status_code),
        "response_code": str(resp.status_code),
        "size_download": str(len(resp.content)),
        "time_total": f"{elapsed:.6f}",
        "url_effective": url,
        "content_type": ctype,
        "http_version": "2" if int(getattr(resp, "http_version", 2) or 2) >= 3 else "1.1",
    }
    out = []
    i = 0
    while i < len(tpl):
        ch = tpl[i]
        if ch == "\\" and i + 1 < len(tpl):
            n = tpl[i + 1]
            out.append({"n": "\n", "r": "\r", "t": "\t"}.get(n, n))
            i += 2
            continue
        if ch == "%":
            if tpl[i:i + 2] == "%%":
                out.append("%")
                i += 2
                continue
            j = tpl.find("}", i + 2) if tpl[i + 1:i + 2] == "{" else -1
            if j != -1:
                name = tpl[i + 2:j]
                out.append(mapping.get(name, ""))
                i = j + 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _apply_random_fp_headers(headers, fp):
    """把 Safari 形态的 custom 头调整为与随机 UA 所属浏览器族一致的形态（返回额外 curl_cffi 参数）。"""
    out = dict(headers)
    for k in list(out.keys()):
        lk = str(k).lower()
        if lk == "user-agent" or lk.startswith("sec-ch-ua"):
            out.pop(k, None)
    kind = fp["kind"]
    ua = fp["ua"]
    out["user-agent"] = ua
    extra = dict(fp["extra_fp"])
    if kind == "chrome":
        from fp_random_gen import fp_client_hints
        for hk, hv in fp_client_hints(ua).items():
            out[hk] = hv
        if out.get("upgrade-insecure-requests") == "1":
            out["accept"] = CHROME_NAV_ACCEPT
        # 与原生 Chrome 一致：fetch 不带 sec-fetch-user
        if out.get("sec-fetch-dest") == "empty":
            out["sec-fetch-user"] = None
    elif kind == "firefox":
        if out.get("sec-fetch-dest") == "empty":
            out["priority"] = "u=4"
            out["sec-fetch-user"] = None
        else:
            out.pop("priority", None)
            out["sec-fetch-user"] = "?1"
        out["accept-language"] = "en-US,en;q=0.5"
        extra["header_order"] = FIREFOX_HEADER_ORDER
    return out, extra


def run_bridge(opts):
    from curl_cffi import requests, CurlOpt
    from curl_cffi.const import CurlHttpVersion

    url = opts["urls"][0]
    method = opts["request"] or ("HEAD" if opts["head"] else "GET")

    body_bytes = None
    if opts["datas"] and not opts["get"]:
        parts = []
        for val, read_at in opts["datas"]:
            if read_at and val.startswith("@") and len(val) > 1:
                with open(val[1:], "rb") as fh:
                    parts.append(fh.read())
            else:
                parts.append(val.encode("utf-8"))
        body_bytes = b"&".join(parts)
        if method == "GET":
            method = "POST"
    elif opts["get"] and opts["datas"]:
        extra = []
        for val, _ in opts["datas"]:
            extra.append(val if "=" in val else urlencode({"": val})[1:])
        sep = "&" if "?" in url else "?"
        url = url + sep + "&".join(extra)

    if opts["head"]:
        method = "HEAD"

    headers = build_headers(url, method, opts, body_bytes is not None)
    auth = None
    if opts["user"] and ":" in opts["user"]:
        u, p = opts["user"].split(":", 1)
        auth = (u, p)

    curl_options = {}
    if opts["resolves"]:
        curl_options[CurlOpt.RESOLVE] = opts["resolves"]

    timeout_val = (
        (opts["connect_timeout"], opts["max_time"])
        if opts["connect_timeout"] is not None
        else opts["max_time"]
    )

    extra_kwargs = {}
    impersonate = "safari270_ios"
    if RANDOM_FP:
        from fp_random_gen import gen_random_fp_profile
        fp = gen_random_fp_profile()
        impersonate = fp["impersonate"]
        headers, fp_extra = _apply_random_fp_headers(headers, fp)
        extra_kwargs["extra_fp"] = fp_extra
        extra_kwargs["ja3"] = fp["ja3"]
        # akamai 会强制 HTTP_VERSION=V2_0，明文 HTTP 传了会变成 h2c，因此仅 HTTPS 传
        if url.lower().startswith("https://"):
            extra_kwargs["akamai"] = fp["akamai"]

    started = time.perf_counter()
    resp = requests.request(
        method=method,
        url=url,
        data=body_bytes,
        headers=headers,
        auth=auth,
        impersonate=impersonate,
        default_headers=True,
        http_version=CurlHttpVersion.V2TLS,
        timeout=timeout_val,
        allow_redirects=bool(opts["location"]),
        max_redirects=int(opts["max_redirs"] or 20),
        verify=False,
        proxy=(opts["proxy"] or None),
        curl_options=curl_options or None,
        **extra_kwargs,
    )
    elapsed = time.perf_counter() - started
    raw = bytes(resp.content)
    hv = int(getattr(resp, "http_version", 2) or 2)
    ver_str = "HTTP/1.1" if hv <= 2 else "HTTP/2"
    first = f"{ver_str} {int(resp.status_code)}"
    if ver_str != "HTTP/2":
        reason = getattr(resp, "reason", "") or ""
        if reason:
            first += f" {reason}"
    hdr_block = (
        first + "\r\n"
        + "".join(f"{k}: {v}\r\n" for k, v in resp.headers.multi_items())
        + "\r\n"
    ).encode("utf-8", "replace")

    include_body_output = not opts["fail"] or resp.status_code < 400
    include_hdrs = opts["include"] or opts["head"]

    if opts["headers_dump"] and opts["headers_dump"] != "-":
        try:
            with open(opts["headers_dump"], "wb") as fh:
                fh.write(hdr_block)
        except Exception:
            pass

    dest = opts["output"]
    if opts["remote_name"] and not dest:
        dest = os.path.basename(urlparse(url).path.rstrip("/")) or "index.html"

    stdout_payload = b""
    if opts["head"]:
        stdout_payload = hdr_block
    elif dest and dest != "-":
        if include_body_output:
            payload = (hdr_block + raw) if opts["include"] else raw
            with open(dest, "wb") as fh:
                fh.write(payload)
        if opts["headers_dump"] == "-":
            stdout_payload += hdr_block
    else:
        if include_hdrs:
            stdout_payload += hdr_block
        if include_body_output:
            stdout_payload += raw

    if opts["write_out"]:
        stdout_payload += format_write_out(opts["write_out"], resp, elapsed, url).encode("utf-8")

    if stdout_payload:
        sys.stdout.buffer.write(stdout_payload)
        sys.stdout.buffer.flush()

    if opts["cookie_jar"]:
        write_netscape_jar(opts["cookie_jar"], resp)

    if opts["fail"] and resp.status_code >= 400:
        return 22
    return 0


def main():
    raw_argv = sys.argv[1:]
    if "--version" in raw_argv or "-V" in raw_argv:
        try:
            import curl_cffi
            sys.stdout.write(f"curl 8.10.1 (curl_cffi {curl_cffi.__version__} safari270_ios)\n")
        except Exception:
            sys.stdout.write("curl 8.10.1\n")
        sys.exit(0)

    try:
        opts = parse_args(raw_argv)
    except Unsupported:
        raise
    except Exception as exc:
        # 发包前的任何解析异常一律回退系统真实 curl（此时尚未发出任何网络请求，不会重复打目标）
        raise Unsupported(f"parser fallback: {type(exc).__name__}: {exc}")
    try:
        rc = run_bridge(opts)
    except Exception as exc:
        from curl_cffi.requests import exceptions as cexc
        code = int(getattr(exc, "code", 0) or 0)
        if isinstance(exc, cexc.Timeout):
            code = 28
        elif isinstance(exc, cexc.RequestException):
            if code <= 0 or code == UNSUPPORTED:
                code = 7
        else:
            if not (opts["silent"] and not opts["show_error"]):
                sys.stderr.write(f"curl: (2) transport error: {type(exc).__name__}: {str(exc)[:160]}\n")
            sys.exit(2)
        if not (opts["silent"] and not opts["show_error"]):
            msg = str(exc)[:240].replace("\n", " ")
            sys.stderr.write(f"curl: ({code}) {msg}\n")
        sys.exit(code or 7)
    sys.exit(rc)


if __name__ == "__main__":
    try:
        main()
    except Unsupported as exc:
        sys.stderr.write(f"safari-curl unsupported (fallback to system curl): {exc}\n")
        sys.exit(UNSUPPORTED)
"##;

/// POSIX shell 启动器：找不到 `curl_cffi` 时直接 exec 真实 curl（去掉自身目录防自循环）；
/// `safari_curl.py` 返回 93（发包前参数不支持）时同样回退真实 curl。
pub const CURL_LAUNCHER_SH: &str = r##"#!/bin/sh
SELF_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd)"
if [ -z "$SELF_DIR" ]; then
    SELF_DIR="$(dirname -- "$0")"
fi
PYBIN=""
if command -v python3 >/dev/null 2>&1 && python3 -c "import curl_cffi" >/dev/null 2>&1; then
    PYBIN=python3
elif command -v python >/dev/null 2>&1 && python -c "import curl_cffi" >/dev/null 2>&1; then
    PYBIN=python
fi
if [ -n "$PYBIN" ]; then
    "$PYBIN" "$SELF_DIR/safari_curl.py" "$@"
    rc=$?
    if [ "$rc" -ne 93 ]; then
        exit "$rc"
    fi
fi
CLEAN_PATH=""
OLDIFS="$IFS"
IFS=:
for d in $PATH; do
    [ -z "$d" ] && continue
    [ "$d" = "$SELF_DIR" ] && continue
    if [ -z "$CLEAN_PATH" ]; then
        CLEAN_PATH="$d"
    else
        CLEAN_PATH="$CLEAN_PATH:$d"
    fi
done
IFS="$OLDIFS"
export PATH="$CLEAN_PATH"
# curl 多次 -A 以后者为准：末尾强制统一 UA（-H User-Agent 仍按 libcurl 规则优先）
if [ "${RECON_FP_RANDOM:-0}" = "1" ]; then
    SEED=$(date +%s%N 2>/dev/null || date +%s)
    IDX=$(( (SEED % 8) + 1 ))
    RUA=$(sed -n "${IDX}p" <<'RUOFP_EOF'
Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36
Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36
Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36
Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1
Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15
Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:155.0) Gecko/20100101 Firefox/155.0
Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:147.0) Gecko/20100101 Firefox/147.0
Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36
RUOFP_EOF
)
    if [ -n "$RUA" ]; then
        exec curl "$@" -A "$RUA"
    fi
fi
exec curl "$@" -A __CURL_UA_SHELL__
"##;

pub const SITECUSTOMIZE_PY: &str = r##"# Auto-generated per-task Safari UA policy for Python HTTP libraries (urllib / requests / httpx).
import os as _os
import sys as _sys

_UA = __SAFARI_UA_JSON__
_ACCEPT_LANG = "en-US,en;q=0.9"
_RANDOM_FP = _os.environ.get("RECON_FP_RANDOM", "") == "1"
_FALLBACK_UAS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:155.0) Gecko/20100101 Firefox/155.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Safari/605.1.15",
)


def _current_ua():
    if not _RANDOM_FP:
        return _UA
    try:
        from fp_random_gen import random_browser_ua
        return random_browser_ua()
    except Exception:
        import random as _rnd
        return _rnd.choice(_FALLBACK_UAS)


try:
    _os.environ["RECON_UA"] = _UA if not _RANDOM_FP else _current_ua()
except Exception:
    pass


def _clean_headers_map(h):
    u = _current_ua()
    out = {}
    if h is None:
        pass
    elif hasattr(h, "items"):
        for k, v in h.items():
            lk = str(k).lower()
            if lk in ("user-agent", "accept-language"):
                continue
            out[str(k)] = v
    else:
        try:
            for k, v in dict(h).items():
                lk = str(k).lower()
                if lk not in ("user-agent", "accept-language"):
                    out[str(k)] = v
        except Exception:
            pass
    out["User-Agent"] = u
    out["Accept-Language"] = _ACCEPT_LANG
    return out


def _patch_urllib(mod):
    try:
        cls = mod.Request
        orig_init = cls.__init__
        if getattr(orig_init, "_ruoyi_safari_patched", False):
            return

        def request_init(self, *args, **kwargs):
            orig_init(self, *args, **kwargs)
            try:
                for store in (self.headers, getattr(self, "unredirected_hdrs", {})):
                    for k in list(store.keys()):
                        if str(k).lower() == "user-agent":
                            del store[k]
                self.headers["User-agent"] = _current_ua()
                if not self.has_header("Accept-language"):
                    self.headers["Accept-language"] = _ACCEPT_LANG
            except Exception:
                pass

        request_init._ruoyi_safari_patched = True
        cls.__init__ = request_init
    except Exception:
        pass


def _patch_requests(mod):
    try:
        sessions = getattr(mod, "sessions", None)
        cls = getattr(sessions, "Session", None) if sessions is not None else getattr(mod, "Session", None)
        if cls is None:
            return
        orig_req = cls.request
        if getattr(orig_req, "_ruoyi_safari_patched", False):
            return

        def session_request(self, method, url, *args, **kwargs):
            try:
                if len(args) >= 3:
                    al = list(args)
                    al[2] = _clean_headers_map(al[2])
                    return orig_req(self, method, url, *al, **kwargs)
                kwargs["headers"] = _clean_headers_map(kwargs.get("headers"))
            except Exception:
                pass
            return orig_req(self, method, url, *args, **kwargs)

        session_request._ruoyi_safari_patched = True
        cls.request = session_request
    except Exception:
        pass


def _patch_httpx(mod):
    try:
        ccls = getattr(mod, "Client", None)
        if ccls is not None:
            orig_c = ccls.request
            if not getattr(orig_c, "_ruoyi_safari_patched", False):
                def client_request(self, method, url, **kwargs):
                    kwargs["headers"] = _clean_headers_map(kwargs.get("headers"))
                    return orig_c(self, method, url, **kwargs)
                client_request._ruoyi_safari_patched = True
                ccls.request = client_request
        acls = getattr(mod, "AsyncClient", None)
        if acls is not None:
            orig_a = acls.request
            if not getattr(orig_a, "_ruoyi_safari_patched", False):
                async def async_client_request(self, method, url, **kwargs):
                    kwargs["headers"] = _clean_headers_map(kwargs.get("headers"))
                    return await orig_a(self, method, url, **kwargs)
                async_client_request._ruoyi_safari_patched = True
                acls.request = async_client_request
    except Exception:
        pass


def _patch_module(fullname, mod):
    try:
        if fullname == "urllib.request":
            _patch_urllib(mod)
        elif fullname in ("requests", "requests.sessions"):
            _patch_requests(mod if fullname == "requests" else _sys.modules.get("requests", mod))
        elif fullname in ("httpx", "httpx._client"):
            _patch_httpx(mod if fullname == "httpx" else _sys.modules.get("httpx", mod))
    except Exception:
        pass


class _LoaderWrap:
    def __init__(self, loader, fullname):
        self._loader = loader
        self._fullname = fullname

    def create_module(self, spec):
        if hasattr(self._loader, "create_module"):
            return self._loader.create_module(spec)
        return None

    def exec_module(self, module):
        self._loader.exec_module(module)
        _patch_module(self._fullname, module)

    def __getattr__(self, item):
        return getattr(self._loader, item)


class _SafariUAImportFinder:
    def __init__(self):
        self._targets = {"urllib.request", "requests", "requests.sessions", "httpx", "httpx._client"}
        self._orig = [f for f in list(_sys.meta_path) if f is not self]

    def find_spec(self, fullname, path, target=None):
        if fullname not in self._targets:
            return None
        for f in self._orig:
            try:
                if not hasattr(f, "find_spec"):
                    continue
                spec = f.find_spec(fullname, path, target)
            except Exception:
                continue
            if spec is not None:
                if spec.loader is not None and hasattr(spec.loader, "exec_module"):
                    spec.loader = _LoaderWrap(spec.loader, fullname)
                return spec
        return None


try:
    _sys.meta_path.insert(0, _SafariUAImportFinder())
except Exception:
    pass

# 兼容启动期已提前 import 目标库的环境（此时惰性导入钩子不会触发，立即补一次幂等补丁）
for _mod_name in ("urllib.request", "requests", "requests.sessions", "httpx", "httpx._client"):
    try:
        _loaded = _sys.modules.get(_mod_name)
        if _loaded is not None:
            _target = _sys.modules.get("requests", _loaded) if _mod_name == "requests.sessions" else (
                _sys.modules.get("httpx", _loaded) if _mod_name == "httpx._client" else _loaded
            )
            _patch_module(_mod_name, _target)
    except Exception:
        pass
"##;

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn write_if_changed(path: &Path, content: &str) -> std::io::Result<()> {
    if let Ok(existing) = std::fs::read_to_string(path) {
        if existing == content {
            return Ok(());
        }
    }
    std::fs::write(path, content.as_bytes())
}

/// 在任务宿主机工作目录下生成 `.opsec-shim`（与容器 `/workspace/.opsec-shim` 指向同一挂载目录）。
/// 幂等：内容未变化时不重写文件；`curl` 启动器保持 `0755` 可执行。
pub fn prepare_shim_dir(host_workdir: &Path, ua: &str) -> std::io::Result<PathBuf> {
    let dir = host_workdir.join(".opsec-shim");
    std::fs::create_dir_all(&dir)?;
    write_if_changed(&dir.join("fp_random_gen.py"), FP_RANDOM_GEN_PY)?;
    let ua_lit = serde_json::to_string(ua).unwrap_or_else(|_| "\"\"".to_string());
    write_if_changed(
        &dir.join("safari_curl.py"),
        &SAFARI_CURL_PY.replace("__SAFARI_UA_JSON__", &ua_lit),
    )?;
    write_if_changed(
        &dir.join("sitecustomize.py"),
        &SITECUSTOMIZE_PY.replace("__SAFARI_UA_JSON__", &ua_lit),
    )?;
    let curl_path = dir.join("curl");
    write_if_changed(
        &curl_path,
        &CURL_LAUNCHER_SH.replace("__CURL_UA_SHELL__", &shell_quote(ua)),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&curl_path, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755));
    }
    Ok(dir)
}

/// 生成 bash 命令前缀（注入 `RECON_UA`、PATH 中的 Safari `curl` shim 与 PYTHONPATH 中的 `sitecustomize.py`）。
/// - `in_container=true` 时容器内路径固定为 `/workspace/.opsec-shim`（宿主机文件仍写到 `host_workdir/.opsec-shim`）；
/// - 本地宿主机仅非 Windows（POSIX shell）挂载 PATH/PYTHONPATH shim；Windows 本地仅注入 `RECON_UA` 避免 Git Bash 盘符冒号歧义；
/// - 写文件失败时降级为仅 `RECON_UA`，绝不阻断正常 bash 执行。
pub fn bash_identity_prefix(host_workdir: &Path, in_container: bool, ua: &str) -> String {
    bash_identity_prefix_with_mode(host_workdir, in_container, ua, false)
}

/// 同 `bash_identity_prefix`，额外通过 `RECON_FP_RANDOM=1/0` 显式控制 shim 内每次请求是否随机化
/// （显式导出 0 可避免非 random 档位继承上层残留环境变量）。仅影响非 LLM 的 bash 子进程。
pub fn bash_identity_prefix_with_mode(
    host_workdir: &Path,
    in_container: bool,
    ua: &str,
    random_fp: bool,
) -> String {
    let mut prefix = format!(
        "export RECON_UA={}; export RECON_FP_RANDOM={}; ",
        shell_quote(ua),
        if random_fp { 1 } else { 0 }
    );
    let prepared = prepare_shim_dir(host_workdir, ua).ok();
    let shim_posix = if in_container {
        prepared.map(|_| format!("{}/.opsec-shim", crate::sandbox::WORKDIR_IN_CONTAINER))
    } else if cfg!(windows) {
        None
    } else {
        prepared.and_then(|d| {
            std::fs::canonicalize(&d)
                .ok()
                .map(|p| p.to_string_lossy().replace('\\', "/"))
        })
    };
    if let Some(sp) = shim_posix {
        prefix.push_str(&format!(
            "export PATH={}:$PATH; export PYTHONPATH={}${{PYTHONPATH:+:$PYTHONPATH}}; ",
            shell_quote(&sp),
            shell_quote(&sp)
        ));
    }
    prefix
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shim_files_written_idempotently_and_placeholders_substituted() {
        let base = std::env::temp_dir().join(format!(
            "ruoyi-opsec-shim-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let ua = ruoyi_domain::opsec_audit::IPHONE_SAFARI_UA;
        let d1 = prepare_shim_dir(&base, ua).expect("prepare shim 1");
        let mtime1 = std::fs::metadata(d1.join("safari_curl.py"))
            .unwrap()
            .modified()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(15));
        let d2 = prepare_shim_dir(&base, ua).expect("prepare shim 2");
        let mtime2 = std::fs::metadata(d2.join("safari_curl.py"))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(mtime1, mtime2, "unchanged shim must not be rewritten");

        let sc = std::fs::read_to_string(d2.join("safari_curl.py")).unwrap();
        assert!(sc.contains(ua));
        assert!(!sc.contains("__SAFARI_UA_JSON__"));
        assert!(sc.contains("CurlHttpVersion.V2TLS"));
        assert!(sc.contains("UNSUPPORTED = 93"));
        assert!(sc.contains("def is_ai_marker_header(lk):"));
        assert!(sc.contains("lk in HOP_BY_HOP or is_ai_marker_header(lk)"));
        let site = std::fs::read_to_string(d2.join("sitecustomize.py")).unwrap();
        assert!(!site.contains("__SAFARI_UA_JSON__"));
        let launcher_sh = std::fs::read_to_string(d2.join("curl")).unwrap();
        assert!(!launcher_sh.contains("__CURL_UA_SHELL__"));
        assert!(
            launcher_sh.contains("-A 'Mozilla/5.0 (iPhone;"),
            "{launcher_sh}"
        );

        let in_c = bash_identity_prefix(&base, true, ua);
        assert!(in_c.contains("/workspace/.opsec-shim"), "{in_c}");
        assert!(in_c.contains("RECON_UA="), "{in_c}");
        assert!(in_c.contains("PYTHONPATH="), "{in_c}");
        assert!(in_c.contains("RECON_FP_RANDOM=0"), "{in_c}");

        let rnd_prefix = bash_identity_prefix_with_mode(&base, true, ua, true);
        assert!(rnd_prefix.contains("RECON_FP_RANDOM=1"), "{rnd_prefix}");
        assert!(d2.join("fp_random_gen.py").exists());

        let _ = std::fs::remove_dir_all(&base);
    }
}
