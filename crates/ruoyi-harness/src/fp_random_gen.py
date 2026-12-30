# 随机浏览器 TLS / JA3 / JA4 / Akamai / UA 指纹生成器（纯函数，无网络与进程副作用）。
# 单源复用：
#   1) ruoyi-harness `SAFARI_BRIDGE_PY` 前置拼接本文件；
#   2) ruoyi-server `opsec_shim` 原样写入 `.opsec-shim/fp_random_gen.py` 供 curl/Python shim 导入。
# 安全约束（均经 curl_cffi 0.17.1 + tls.peet.ws 实测）：
#   - 仅使用 curl_cffi 白名单内的密码套件与曲线 ID；
#   - 绝不删除 TLS1.3 三大套件（4865-4867），可选裁剪仅限纯可选扩展（5/18/27/28/34/35）；
#   - 曲线保留 X25519(29) 在前两位，签名算法全量保留只打乱顺序（避免服务端 ECDSA 证书握手失败）；
#   - 从 JA3 字符串中剔除 padding 扩展 21，开启 tls_grease，每次随机 Akamai SETTINGS/窗口与扩展顺序。
import random
import re
import warnings

from curl_cffi.requests.impersonate import TLS_CIPHER_NAME_MAP, TLS_EC_CURVES_MAP

warnings.filterwarnings("ignore")

FP_BASE_PROFILES = {
    "chrome142": {
        "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
        "ja3": "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-45-43-35-5-13-65281-10-11-17613-23-27-18-65037-16-51,4588-29-23-24,0",
        "akamai": "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
    },
    "chrome145": {
        "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36",
        "ja3": "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,17613-35-11-18-45-5-65037-10-16-13-27-0-51-43-65281-23,4588-29-23-24,0",
        "akamai": "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
    },
    "chrome136": {
        "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
        "ja3": "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,51-10-17613-65037-0-65281-35-27-18-16-13-5-43-45-23-11,4588-29-23-24,0",
        "akamai": "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
    },
    "chrome131_android": {
        "ua": "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
        "ja3": "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,10-35-65037-45-13-51-0-5-23-11-18-65281-43-17513-27-16,29-23-24,0",
        "akamai": "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
    },
    "safari270_ios": {
        "ua": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1",
        "ja3": "771,4866-4867-4865-49196-49195-52393-49200-49199-52392-49162-49161-49172-49171-157-156-53-47-49160-49170-10,0-23-65281-10-11-16-5-13-18-51-45-43-27,4588-29-23-24-25,0",
        "akamai": "2:0;3:100;4:2097152;9:1|10420225|0|m,s,a,p"
    },
    "safari260_ios": {
        "ua": "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1",
        "ja3": "771,4865-4866-4867-49196-49195-52393-49200-49199-52392-49162-49161-49172-49171-157-156-53-47-49160-49170-10,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-21,29-23-24-25,0",
        "akamai": "2:0;3:100;4:2097152;9:1|10420225|0|m,s,a,p"
    },
    "safari270": {
        "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Safari/605.1.15",
        "ja3": "771,4866-4867-4865-49196-49195-52393-49200-49199-52392-49162-49161-49172-49171-157-156-53-47-49160-49170-10,0-23-65281-10-11-16-5-13-18-51-45-43-27,4588-29-23-24-25,0",
        "akamai": "2:0;3:100;4:2097152;9:1|10420225|0|m,s,a,p"
    },
    "safari260": {
        "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15",
        "ja3": "771,4866-4867-4865-49196-49195-52393-49200-49199-52392-49162-49161-49172-49171-157-156-53-47-49160-49170-10,0-23-65281-10-11-35-16-5-13-18-51-45-43-27,4588-29-23-24-25,0",
        "akamai": "2:0;3:100;4:2097152;9:1|10420225|0|m,s,a,p"
    },
    "safari184": {
        "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Safari/605.1.15",
        "ja3": "771,4865-4866-4867-49196-49195-52393-49200-49199-52392-49162-49161-49172-49171-157-156-53-47-49160-49170-10,0-23-65281-10-11-16-5-13-18-51-45-43-27-21,29-23-24-25,0",
        "akamai": "2:0;3:100;4:2097152;9:1|10420225|0|m,s,a,p"
    },
    "firefox155": {
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:155.0) Gecko/20100101 Firefox/155.0",
        "ja3": "771,4865-4867-4866-49195-49199-52393-52392-49196-49200-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-34-18-51-43-13-45-28-27-65037,4588-29-23-24-25-256-257,0",
        "akamai": "1:65536;2:0;4:131072;5:16384|12517377|0|m,p,a,s"
    },
    "firefox160": {
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0",
        "ja3": "771,4865-4867-4866-49195-49199-52393-52392-49196-49200-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-34-18-51-43-13-45-28-27-65037,4588-29-23-24-25,0",
        "akamai": "1:65536;2:0;4:131072;5:16384|12517377|0|m,p,a,s"
    },
    "firefox147": {
        "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:147.0) Gecko/20100101 Firefox/147.0",
        "ja3": "771,4865-4867-4866-49195-49199-52393-52392-49196-49200-49162-49161-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-34-18-51-43-13-45-28-27-65037,4588-29-23-24-25-256-257,0",
        "akamai": "1:65536;2:0;4:131072;5:16384|12517377|0|m,p,a,s"
    }
}


FP_UA_OVERRIDES = {
    "chrome142": [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
    ],
    "chrome145": [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36"
    ],
    "chrome136": [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"
    ],
    "chrome131_android": [
        "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
    ],
    "safari270_ios": [
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1"
    ],
    "safari270": [
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Safari/605.1.15"
    ],
    "safari260_ios": [
        "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1"
    ],
    "safari260": [
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15"
    ],
    "safari184": [
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Safari/605.1.15"
    ],
    "firefox155": [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:155.0) Gecko/20100101 Firefox/155.0",
        "Mozilla/5.0 (X11; Linux x86_64; rv:155.0) Gecko/20100101 Firefox/155.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 15.0; rv:155.0) Gecko/20100101 Firefox/155.0"
    ],
    "firefox160": [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0",
        "Mozilla/5.0 (X11; Linux x86_64; rv:160.0) Gecko/20100101 Firefox/160.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 15.0; rv:160.0) Gecko/20100101 Firefox/160.0"
    ],
    "firefox147": [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:147.0) Gecko/20100101 Firefox/147.0",
        "Mozilla/5.0 (X11; Linux x86_64; rv:147.0) Gecko/20100101 Firefox/147.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:147.0) Gecko/20100101 Firefox/147.0"
    ]
}

SAFE_OPTIONAL_EXTS = {5, 18, 27, 28, 34, 35}

SIG_ALGS_FULL = [
    "ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256", "rsa_pkcs1_sha256",
    "ecdsa_secp384r1_sha384", "rsa_pss_rsae_sha384", "rsa_pkcs1_sha384",
    "rsa_pss_rsae_sha512", "rsa_pkcs1_sha512",
]

# 供纯 UA 场景（如 sitecustomize 钩 urllib/requests/httpx）随机抽取：覆盖桌面与移动 Chrome/Firefox/Safari
RANDOM_UA_POOL = sorted({u for uas in FP_UA_OVERRIDES.values() for u in uas})


def fp_family_of(impersonate):
    s = (impersonate or "").lower()
    if s.startswith("firefox") or s.startswith("tor"):
        return "firefox"
    if s.startswith("safari"):
        return "safari"
    return "chrome"


def fp_client_hints(ua):
    """按 UA 推导与浏览器族一致的 Chromium Client Hints（Chrome 专属）。"""
    ver_m = re.search(r"Chrome/(\d+)", ua or "")
    ver = ver_m.group(1) if ver_m else "142"
    ul = (ua or "").lower()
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
    mobile = "?1" if ("android" in ul or "mobile" in ul) else "?0"
    return {
        "sec-ch-ua": f'"Chromium";v="{ver}", "Google Chrome";v="{ver}", "Not_A Brand";v="99"',
        "sec-ch-ua-mobile": mobile,
        "sec-ch-ua-platform": plat,
    }


def gen_random_fp_profile(rng=None):
    """每次调用返回一套新的 {impersonate, ua, ja3, akamai, extra_fp, kind}，同时改变 JA3/JA4/TLS/H2/UA。"""
    rng = rng or random.SystemRandom()
    imp = rng.choice(list(FP_BASE_PROFILES.keys()))
    b = FP_BASE_PROFILES[imp]
    kind = fp_family_of(imp)
    _, c_raw, e_raw, c_list, _ = b["ja3"].split(",")
    cipher_map = set(TLS_CIPHER_NAME_MAP.keys())
    curve_map = set(TLS_EC_CURVES_MAP.keys())
    ciphers = [int(x) for x in c_raw.split("-") if int(x) in cipher_map]
    exts = [int(x) for x in e_raw.split("-") if int(x) != 21]
    curves = [int(x) for x in c_list.split("-") if int(x) in curve_map]

    # 1. 密码套件：100% 保留原生密码集合与数量（JA4_a 密码计数与 JA4_b 保持真实浏览器原貌），
    #    仅打乱排列顺序改变 JA3（80% 保持 TLS1.3 三套件在前更符合真实浏览器 ClientHello）。
    tls13_c = [x for x in ciphers if 4865 <= x <= 4867]
    tls12_c = [x for x in ciphers if not (4865 <= x <= 4867)]
    t13 = rng.sample(tls13_c, len(tls13_c))
    t12 = rng.sample(tls12_c, len(tls12_c))
    c = (t13 + t12) if rng.random() < 0.8 else rng.sample(tls13_c + tls12_c, len(tls13_c) + len(tls12_c))

    # 2. 扩展：安全子集裁剪 + 全排列（同时改变 JA3 与 JA4_a 计数 / JA4_c 扩展集合与顺序）
    mandatory_e = [e for e in exts if e not in SAFE_OPTIONAL_EXTS]
    opt_e = [e for e in exts if e in SAFE_OPTIONAL_EXTS and rng.random() < 0.75]
    e = mandatory_e + opt_e
    rng.shuffle(e)

    # 3. 曲线：全量合法曲线打乱，X25519(29) 保持在前两位利于 key_share 命中
    cv = curves[:]
    rng.shuffle(cv)
    if 29 in cv and cv.index(29) > 1:
        cv.remove(29)
        cv.insert(rng.choice([0, 1]), 29)

    ja3 = f"771,{'-'.join(map(str, c))},{'-'.join(map(str, e))},{'-'.join(map(str, cv))},0"

    # 4. 签名算法：全量保留（含 ecdsa_secp256r1_sha256）只打乱顺序，改变 JA4_c 签名段
    sig = SIG_ALGS_FULL[:]
    rng.shuffle(sig)

    # 5. Akamai HTTP/2 指纹：SETTINGS 顺序/窗口值与 WINDOW_UPDATE 按浏览器族扰动
    settings_s, wu, streams, horder = b["akamai"].split("|")
    kv = {}
    for item in settings_s.replace(",", ";").split(";"):
        if ":" in item:
            k, v = item.split(":", 1)
            kv[int(k)] = int(v)
    if kind == "chrome":
        kv[4] = rng.choice([6291456, 4194304, 8388608])
        wu_choices = [15663105, 10485760, 16777216]
    elif kind == "safari":
        kv[4] = rng.choice([2097152, 1048576, 4194304])
        wu_choices = [10420225, 16777216]
    else:
        kv[4] = rng.choice([131072, 262144])
        wu_choices = [12517377, 12582912]
    items = list(kv.items())
    rng.shuffle(items)
    new_settings = ";".join(f"{k}:{v}" for k, v in items)
    akamai = f"{new_settings}|{rng.choice(wu_choices)}|{streams}|{horder}"

    extra_fp = {
        "tls_grease": True,
        "tls_permute_extensions": False,
        "tls_signature_algorithms": sig,
    }
    uas = FP_UA_OVERRIDES.get(imp) or [b["ua"]]
    return {
        "impersonate": imp,
        "ua": rng.choice(uas),
        "ja3": ja3,
        "akamai": akamai,
        "extra_fp": extra_fp,
        "kind": kind,
    }


def random_browser_ua(rng=None):
    rng = rng or random.SystemRandom()
    return rng.choice(RANDOM_UA_POOL)
