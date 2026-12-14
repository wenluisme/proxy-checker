# -*- coding: utf-8 -*-
"""
出口一致性检测(思路和探测点来自开源 yt1988/egresslens「出口照妖镜」,MIT)。

经同一条代理,同时访问十几个 IP 查询站、AI 服务和常用网站(Cloudflare 的 /cdn-cgi/trace),
看每个网站看到的出口 IP / 国家是否一致:
  · 全部一致            → 出口稳定,网站看到的都是同一个 IP
  · IP 不同、国家相同    → 轮换代理每个请求换 IP(没开粘性会话),或多出口负载均衡
  · 国家也不同          → 出口混乱 / 分流规则 / 代理商按目标站分配了不同地区
客户说「ChatGPT 识别的国家和测出来的不一样」「账号老是换 IP 被风控」时用。
"""

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor

import proxy_test as core
import unlock_check


def _j(t):
    return json.loads(t)


def _first_ip(t):
    m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:]+)", t)
    return m.group(1) if m else ""


def _trace(t):
    d = dict(x.split("=", 1) for x in t.splitlines() if "=" in x)
    return d.get("ip", ""), d.get("loc", "")


def _r_ipinfo(t):
    d = _j(t); return d.get("ip", ""), d.get("country", "")


def _r_ipsb(t):
    d = _j(t); return d.get("ip", ""), d.get("country_code", "")


def _r_ipapico(t):
    d = _j(t); return d.get("ip", ""), d.get("country_code") or d.get("country", "")


def _r_ipwho(t):
    d = _j(t); return d.get("ip", ""), d.get("country_code", "")


def _r_geojs(t):
    d = _j(t); return d.get("ip", ""), d.get("country_code", "")


def _r_ipleak(t):
    d = _j(t); return d.get("ip", ""), d.get("country_code", "")


def _r_identme(t):
    d = _j(t); return d.get("ip") or d.get("address", ""), d.get("cc", "")


def _r_ipguide(t):
    return _j(t).get("ip", ""), ""  # 它只给国家全名,不参与国家对比


def _r_text(t):
    return _first_ip(t.strip()), ""


def _r_ipapi(t):
    d = _j(t); return d.get("query", ""), d.get("countryCode", "")


# (分组, 名称, URL, 解析函数)
PROBES = [
    ("ip", "ipinfo.io", "https://ipinfo.io/json", _r_ipinfo),
    ("ip", "IP.SB", "https://api.ip.sb/geoip", _r_ipsb),
    ("ip", "ipwho.is", "https://ipwho.is/", _r_ipwho),
    ("ip", "GeoJS", "https://get.geojs.io/v1/ip/geo.json", _r_geojs),
    ("ip", "ipleak.net", "https://ipleak.net/json/", _r_ipleak),
    ("ip", "ident.me", "https://ident.me/json", _r_identme),
    ("ip", "ip.guide", "https://ip.guide/", _r_ipguide),
    ("ip", "icanhazip", "https://icanhazip.com", _r_text),
    ("ip", "ipify", "https://api.ipify.org", _r_text),
    ("ip", "ip-api.com", "http://ip-api.com/json/?fields=query,countryCode", _r_ipapi),
]
for _name, _host in [("ChatGPT", "chatgpt.com"), ("OpenAI", "openai.com"), ("Claude", "claude.ai"),
                     ("Grok", "grok.com"), ("Perplexity", "perplexity.ai"), ("Copilot", "copilot.microsoft.com"),
                     ("DeepL", "deepl.com")]:
    PROBES.append(("ai", _name, f"https://{_host}/cdn-cgi/trace", _trace))
for _name, _host in [("Cloudflare", "www.cloudflare.com"), ("Shopify", "shopify.com"), ("Medium", "medium.com"),
                     ("Coinbase", "coinbase.com"), ("Zoom", "zoom.us"), ("Notion", "notion.so")]:
    PROBES.append(("web", _name, f"https://{_host}/cdn-cgi/trace", _trace))

GROUP_NAME = {"ip": "IP 查询站", "ai": "AI 服务", "web": "常用网站"}


def _one(px, mode, probe, timeout):
    r = _one_try(px, mode, probe, timeout)
    if r.get("error") and "HTTP" not in r["error"]:  # 偶发断连,重试一次
        r = _one_try(px, mode, probe, timeout)
    return r


def _one_try(px, mode, probe, timeout):
    g, name, url, reader = probe
    t0 = time.perf_counter()
    try:
        if url.startswith("http://"):
            r = _plain_http(px, mode, url, timeout)
        else:
            r = unlock_check.fetch(px, mode, url, timeout, follow=2, headers={"Accept": "application/json,text/plain,*/*"})
        if r.status != 200:
            raise RuntimeError(f"HTTP {r.status}")
        ip, cc = reader(r.text)
        if not ip:
            raise RuntimeError("没读到 IP")
        return {"group": g, "name": name, "ip": ip, "cc": (cc or "").upper()[:2],
                "ms": round((time.perf_counter() - t0) * 1000)}
    except unlock_check.TunnelError as e:
        return {"group": g, "name": name, "error": str(e)}
    except Exception as e:
        return {"group": g, "name": name, "error": core.explain(e) if not isinstance(e, (RuntimeError, ValueError)) else str(e)}


def _plain_http(px, mode, url, timeout):
    """http:// 地址:建隧道后发普通 HTTP 请求(fetch 只处理 https)。"""
    import urllib.parse
    u = urllib.parse.urlsplit(url)
    s = (unlock_check._tunnel_http if mode == "http" else unlock_check._tunnel_socks5)(px, u.hostname, u.port or 80, timeout)
    try:
        s.settimeout(timeout)
        path = (u.path or "/") + ("?" + u.query if u.query else "")
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {u.hostname}\r\nUser-Agent: {unlock_check.UA}\r\n"
                  f"Accept: application/json\r\nConnection: close\r\n\r\n".encode())
        buf = b""
        while True:
            c = s.recv(65536)
            if not c:
                break
            buf += c
    finally:
        s.close()
    head, _, body = buf.partition(b"\r\n\r\n")
    m = re.match(rb"HTTP/\d\.\d (\d+)", head)
    if b"chunked" in head.lower():
        out, rest = b"", body
        while rest:
            ln, _, rest = rest.partition(b"\r\n")
            n = int(ln.strip() or b"0", 16)
            if not n:
                break
            out, rest = out + rest[:n], rest[n + 2:]
        body = out
    return unlock_check.Resp(int(m.group(1)) if m else 0, {}, body, url, [])


def check(payload):
    """payload: {proxy, mode?(auto/http/socks5), timeout?}。约 10–20 秒。"""
    line = str(payload.get("proxy") or "").strip()
    try:
        px = core.parse_proxy(line)
    except ValueError as e:
        return {"error": f"代理格式不对:{e}"}
    try:
        timeout = min(max(float(payload.get("timeout") or 10), 3), 20)
    except (TypeError, ValueError):
        timeout = 10
    prep = unlock_check.prepare({"proxy": line, "mode": payload.get("mode") or "auto", "timeout": timeout})
    if not prep.get("ok"):
        return {"error": "代理连不上:" + prep.get("error", "")}
    mode = prep["modes"][0]
    with ThreadPoolExecutor(max_workers=8) as ex:
        rows = list(ex.map(lambda p: _one(px, mode, p, timeout), PROBES))
    return dict(summarize(rows), mode=mode, proxy=prep.get("proxy", ""), at=time.strftime("%Y-%m-%d %H:%M"))


def summarize(rows):
    ok = [r for r in rows if r.get("ip")]
    ips, ccs = {}, {}
    for r in ok:
        ips.setdefault(r["ip"], []).append(r["name"])
        if r.get("cc"):
            ccs.setdefault(r["cc"], []).append(r["name"])
    main_ip = max(ips, key=lambda k: len(ips[k])) if ips else ""
    for r in ok:
        r["differs"] = r["ip"] != main_ip
    if not ok:
        verdict, text = "fail", "所有探测点都没拿到结果"
    elif len(ips) == 1 and len(ccs) <= 1:
        verdict, text = "ok", f"出口稳定:{len(ok)} 个网站看到的都是同一个 IP {main_ip}"
    elif len(ips) == 1:
        verdict = "geo"
        text = (f"出口 IP 固定({main_ip}),但不同网站把它定位到 {len(ccs)} 个国家({'、'.join(sorted(ccs))})。"
                "通常是广播 IP,各家定位库意见不一")
    elif len(ccs) <= 1:
        verdict = "rotate"
        text = (f"出口 IP 不固定:{len(ok)} 个网站看到了 {len(ips)} 个不同 IP(国家相同)。"
                "多半是轮换代理每个请求换 IP、没开粘性会话;要固定 IP 请用 sticky session 或静态 IP")
    else:
        verdict = "mixed"
        text = (f"出口混乱:网站看到了 {len(ips)} 个 IP、{len(ccs)} 个国家({'、'.join(sorted(ccs))})。"
                "不同网站会把你判成不同地区,账号容易被风控")
    return {"verdict": verdict, "text": text, "main_ip": main_ip, "ip_count": len(ips), "cc_count": len(ccs),
            "ips": {k: v for k, v in ips.items()}, "ok": len(ok), "total": len(rows), "rows": rows}
