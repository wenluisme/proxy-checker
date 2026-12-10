# -*- coding: utf-8 -*-
"""
原生 / 广播判定 + SOCKS5 UDP 实测(思路参考开源 nanoip-org/native-isp-proxy-verifier,MIT;代码为本地重写)。

  · RIR 登记(RDAP):rdap.org 引导到 APNIC / ARIN / RIPE / LACNIC / AFRINIC,取网段登记国家、网段名、所属单位;
    查不到时退回 RIPEstat WHOIS。
  · BGP 宣告:RIPEstat network-info / as-overview,取实际宣告这个网段的 ASN 和持有者,标出云厂商 / 机房 ASN。
  · 反向解析(PTR):看像不像家宽主机名。
  · 判定:机房 ASN → 机房;登记国家 ≠ 实际定位国家 → 广播 IP;两者一致 → 原生;缺数据 → 无法判断。
  · SOCKS5 UDP:真做一次 RFC 1928 UDP ASSOCIATE,经代理的 UDP 中继发一个 DNS 查询到 1.1.1.1:53,
    收到回包才算「支持 UDP」(游戏、语音通话、QUIC 需要)。
"""

import json
import os
import random
import re
import socket
import struct
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import ip_quality
import proxy_test as core

_POOL = ThreadPoolExecutor(max_workers=8)

# 云厂商 / 机房 ASN(来自上游项目的列表,补了几家常见的)
HOSTING_ASNS = {
    174: "Cogent", 8075: "Microsoft Azure", 9009: "M247", 13335: "Cloudflare", 14061: "DigitalOcean",
    14618: "Amazon AWS", 15169: "Google Cloud", 16276: "OVHcloud", 16509: "Amazon AWS", 20473: "Vultr",
    24940: "Hetzner", 31898: "Oracle Cloud", 36352: "ColoCrossing", 45102: "Alibaba Cloud",
    37963: "Alibaba Cloud", 46562: "Total Server Solutions", 51167: "Contabo", 60068: "Datacamp / CDN77",
    63949: "Akamai / Linode", 6939: "Hurricane Electric", 132203: "Tencent Cloud", 45090: "Tencent Cloud",
    212238: "Datacamp", 396982: "Google Cloud", 8100: "QuadraNet", 40021: "Contabo US", 62240: "Clouvider",
    9370: "Sakura Internet", 135377: "UCloud", 55990: "Huawei Cloud", 136907: "Huawei Cloud",
}
# 家宽 / 移动运营商反向解析常见特征(只用来提示,不参与判定)
_BROADBAND_PTR = re.compile(
    r"(dynamic|dyn|dsl|adsl|cable|fiber|fibre|ftth|fios|pool|dhcp|broadband|bb|ppp|cust|client|home|res|"
    r"hinet-ip|netvigator|t-ipconnect|wanadoo|virginm|btcentralplus|bbtec|ocn\.ne|dion\.ne|comcast|"
    r"rr\.com|verizon|sbcglobal|telus|shawcable|optusnet|bigpond|vodafone|mobile|lte|5g|4g)", re.I)
_DC_PTR = re.compile(r"(server|vps|host|cloud|static\.|colo|dedicated|datacenter|\.dc\.|aws|azure|googleusercontent|"
                     r"linode|vultr|ovh|hetzner|contabo|digitalocean)", re.I)

RIR_BY_HOST = (("apnic", "APNIC"), ("arin", "ARIN"), ("ripe", "RIPE"), ("lacnic", "LACNIC"), ("afrinic", "AFRINIC"))


def _get_json(url, timeout=10):
    return json.loads(ip_quality._http_get(url, timeout, {"Accept": "application/rdap+json, application/json"}))


def _vcard_name(ent):
    props = (ent.get("vcardArray") or [None, []])[1] or []
    for p in props:
        if isinstance(p, list) and len(p) >= 4 and p[0] == "fn" and isinstance(p[3], str) and p[3].strip():
            return p[3].strip()
    return ""


def _org(ents):
    for role in ("registrant", "administrative", "technical"):
        for e in ents or []:
            if role in (e.get("roles") or []) and _vcard_name(e):
                return _vcard_name(e)
    for e in ents or []:
        n = _vcard_name(e) or _org(e.get("entities"))
        if n:
            return n
    return ""


def _ripestat_whois(ip):
    j = _get_json("https://stat.ripe.net/data/whois/data.json?resource=" + urllib.parse.quote(ip), 8)
    org = net = cc = ""
    for grp in (j.get("data") or {}).get("records") or []:
        for it in grp:
            k, v = str(it.get("key", "")).lower(), str(it.get("value", "")).strip()
            if not v or "BEGIN" in v or "END TOKEN" in v or len(v) > 90 or re.fullmatch(r"[-=*#\s]+", v):
                continue
            if k in ("descr", "orgname", "org-name", "organization name") and not org \
                    and not re.search(r"korea internet|twnic|apnic|jpnic", v, re.I):
                org = v
            if k in ("netname", "network name") and not net:
                net = v
            if k == "country" and not cc and re.fullmatch(r"[A-Za-z]{2}", v):
                cc = v.upper()
    return {"org": org, "netname": net, "cc": cc}


def rdap(ip):
    """网段登记信息。返回 {rir, cc, netname, org, cidr, src} 或 {error}。"""
    url = "https://rdap.org/ip/" + urllib.parse.quote(ip)
    try:
        core._PROXY_HOSTS.add("rdap.org")
        req = urllib.request.Request(url, headers={"User-Agent": ip_quality.UA,
                                                   "Accept": "application/rdap+json, application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            final = r.geturl()
            d = json.loads(r.read().decode("utf-8", "replace"))
        rir = next((n for k, n in RIR_BY_HOST if k in final.lower()), "RIR")
        cc = (d.get("country") or "").upper()
        org = _org(d.get("entities"))
        net = (d.get("name") or "").strip()
        cidr = ""
        c0 = (d.get("cidr0_cidrs") or [None])[0]
        if c0 and (c0.get("v4prefix") or c0.get("v6prefix")):
            cidr = f"{c0.get('v4prefix') or c0.get('v6prefix')}/{c0.get('length')}"
        elif d.get("startAddress"):
            cidr = f"{d['startAddress']} - {d.get('endAddress', '')}"
        # 台湾 / 韩国 / 日本网段在 APNIC 只登记成国家注册局,补一次 RIPEstat 拿真实单位
        if not org or not cc or re.search(r"korea internet|krnic|twnic|jpnic|apnic", org, re.I):
            try:
                s = _ripestat_whois(ip)
                if s["org"] and (not org or re.search(r"korea internet|krnic|twnic|jpnic|apnic", org, re.I)):
                    org = s["org"]
                net, cc = net or s["netname"], cc or s["cc"]
            except Exception:
                pass
        if rir == "APNIC" and cc in ("TW", "KR", "JP"):
            rir = {"TW": "TWNIC", "KR": "KRNIC", "JP": "JPNIC"}[cc] + " / APNIC"
        return {"rir": rir, "cc": cc, "netname": net, "org": org, "cidr": cidr, "src": final}
    except Exception as e:
        try:
            s = _ripestat_whois(ip)
            if s["cc"] or s["org"]:
                return dict(s, rir="RIPEstat WHOIS", cidr="", src="stat.ripe.net")
        except Exception:
            pass
        return {"error": "RIR 登记查询失败:" + ip_quality._errtext(e)}


def bgp(ip):
    """实际宣告网段的 ASN。返回 {asn, holder, prefix, announced} 或 {error}。"""
    try:
        j = _get_json("https://stat.ripe.net/data/network-info/data.json?resource=" + urllib.parse.quote(ip), 10)
        d = j.get("data") or {}
        asns = d.get("asns") or []
        asn = int(asns[0]) if asns and str(asns[0]).isdigit() else None
        out = {"asn": asn, "holder": "", "prefix": d.get("prefix") or "", "announced": bool(asn)}
        if asn:
            try:
                o = (_get_json(f"https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}", 6).get("data") or {})
                out["holder"] = (o.get("holder") or "").strip()
                if isinstance(o.get("announced"), bool):
                    out["announced"] = o["announced"]
            except Exception:
                pass
        return out
    except Exception as e:
        return {"error": "BGP 查询失败:" + ip_quality._errtext(e)}


def ptr(ip):
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(5)
        name = socket.gethostbyaddr(ip)[0]
    except Exception:
        return {"host": "", "kind": "unset"}
    finally:
        socket.setdefaulttimeout(old)
    kind = "broadband" if _BROADBAND_PTR.search(name) else ("datacenter" if _DC_PTR.search(name) else "other")
    return {"host": name, "kind": kind}


def registry(ip, geo_cc=""):
    """RDAP + BGP + PTR + 判定。按 IP 缓存 24 小时(判定部分按实际国家另算)。"""
    ip = ip_quality._valid_ip(ip)
    hit = ip_quality._cget(("reg", ip), 24 * 3600)
    if hit is None:
        jobs = {k: _POOL.submit(f, ip) for k, f in (("rdap", rdap), ("bgp", bgp), ("ptr", ptr))}
        hit = {}
        for k, f in jobs.items():
            try:
                hit[k] = f.result(timeout=25)
            except Exception as e:
                hit[k] = {"error": ip_quality._errtext(e)}
        if not (hit["rdap"].get("error") or hit["bgp"].get("error")):
            ip_quality._cput(("reg", ip), hit)
    out = dict(hit, ip=ip)
    ccs = {}  # 定位来源 -> 国家;多家对比,避免一家库说了算
    if (geo_cc or "").strip():
        ccs["测试台"] = geo_cc.strip().upper()
    try:
        import proxy_web
        c = str((proxy_web.lookup_ip({"ip": ip}) or {}).get("country") or "").upper()
        if len(c) == 2:
            ccs["ipinfo"] = c
    except Exception:
        pass
    try:
        c = (ip_quality.maxmind(ip) or {}).get("cc", "").upper()
        if c:
            ccs["MaxMind"] = c
    except Exception:
        pass
    out["geo_ccs"] = ccs
    geo_cc = ccs.get("测试台") or ccs.get("ipinfo") or ccs.get("MaxMind") or ""
    out["geo_cc"] = geo_cc
    out.update(_verdict(out))
    return out


def _verdict(r):
    rd, bg, pt = r.get("rdap") or {}, r.get("bgp") or {}, r.get("ptr") or {}
    reg, geo, asn = rd.get("cc", ""), r.get("geo_cc", ""), bg.get("asn")
    notes = []
    if asn in HOSTING_ASNS:
        v, text = "hosting", f"机房 IP:宣告 ASN AS{asn} 属于 {HOSTING_ASNS[asn]}(云/机房),不是家宽运营商"
    elif reg and geo:
        vals = sorted(set((r.get("geo_ccs") or {}).values()) or {geo})
        if reg not in vals:
            v, text = "broadcast", f"广播 IP:网段登记在 {reg},实际定位在 {'/'.join(vals)}"
        elif len(vals) > 1:
            other = "/".join(x for x in vals if x != reg)
            v, text = "suspect", f"疑似广播:网段登记在 {reg},但有定位库显示在 {other}(各库意见不一,部分网站会判成 {other})"
        else:
            v, text = "native", f"原生 IP:网段登记国家和实际定位一致({reg})"
    else:
        v, text = "unknown", "无法判断:" + ("没查到网段登记国家" if not reg else "没拿到实际定位国家")
    if bg.get("asn") and not bg.get("announced"):
        notes.append("这个 ASN 目前没有在公网宣告路由")
    if pt.get("kind") == "broadband":
        notes.append(f"反向解析像家宽:{pt['host']}")
    elif pt.get("kind") == "datacenter":
        notes.append(f"反向解析像机房:{pt['host']}")
    elif pt.get("kind") == "unset":
        notes.append("没有反向解析(静态 ISP 网段常见)")
    return {"verdict": v, "text": text, "notes": notes}


# ──────────────────────────── SOCKS5 UDP ────────────────────────────
_REP = {1: "代理服务器内部错误", 2: "代理规则不允许", 3: "网络不可达", 4: "主机不可达", 5: "连接被拒绝",
        6: "超时", 7: "代理不支持 UDP(UDP ASSOCIATE 被关闭)", 8: "地址类型不支持"}


def _recv(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise ConnectionError("代理断开了连接")
        b += c
    return b


def _dns_query(domain="example.com"):
    tx = random.randint(0, 0xFFFF)
    q = struct.pack(">HHHHHH", tx, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in domain.split(".")) + b"\x00\x00\x01\x00\x01"
    return tx, q


def udp(proxy_line, timeout=8, dns_server="1.1.1.1"):
    """真做一次 SOCKS5 UDP ASSOCIATE + DNS 查询。返回 {status: ok/rejected/timeout/auth/error, text, rtt_ms?, relay?}。"""
    px = core.parse_proxy(proxy_line)
    tcp = u = None
    try:
        tcp = socket.create_connection((px.host, int(px.port)), timeout=timeout)  # 已打补丁:绕开本机小火箭
        tcp.settimeout(timeout)
        has_auth = bool(px.user)
        tcp.sendall(bytes([5, 2, 0, 2]) if has_auth else bytes([5, 1, 0]))
        g = _recv(tcp, 2)
        if g[0] != 5:
            return {"status": "error", "text": "这个端口不是 SOCKS5 代理"}
        if g[1] == 0xFF:
            return {"status": "auth", "text": "SOCKS5 拒绝了认证方式"}
        if g[1] == 2:
            if not has_auth:
                return {"status": "auth", "text": "SOCKS5 需要账号密码"}
            ub, pb = px.user.encode(), (px.password or "").encode()
            tcp.sendall(bytes([1, len(ub)]) + ub + bytes([len(pb)]) + pb)
            if _recv(tcp, 2)[1] != 0:
                return {"status": "auth", "text": "SOCKS5 账号密码不对"}
        tcp.sendall(bytes([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]))  # UDP ASSOCIATE 0.0.0.0:0
        h = _recv(tcp, 4)
        if h[1] != 0:
            return {"status": "rejected", "text": _REP.get(h[1], f"代理不支持 UDP(拒绝 UDP ASSOCIATE,返回代码 {h[1]})"), "code": h[1]}
        if h[3] == 1:
            a = _recv(tcp, 6); host = socket.inet_ntoa(a[:4]); port = struct.unpack(">H", a[4:])[0]
        elif h[3] == 3:
            ln = _recv(tcp, 1)[0]; a = _recv(tcp, ln + 2); host = a[:ln].decode(); port = struct.unpack(">H", a[ln:])[0]
        elif h[3] == 4:
            a = _recv(tcp, 18); host = socket.inet_ntop(socket.AF_INET6, a[:16]); port = struct.unpack(">H", a[16:])[0]
        else:
            return {"status": "error", "text": "代理返回了看不懂的中继地址"}
        if host in ("0.0.0.0", "::"):
            host = tcp.getpeername()[0]
        if not port:
            return {"status": "rejected", "text": "代理返回的 UDP 中继端口是 0(没开 UDP 中继)"}
        relay = f"{host}:{port}"
        fam = socket.AF_INET6 if ":" in host else socket.AF_INET
        u = socket.socket(fam, socket.SOCK_DGRAM)
        idx = core._physical_ifindex() if px.host in core._PROXY_HOSTS else 0
        if idx and not host.startswith(("198.18.", "198.19.")):  # 本机开着小火箭 TUN 时,UDP 也绑物理网卡直连
            try:
                u.setsockopt(socket.IPPROTO_IPV6 if fam == socket.AF_INET6 else socket.IPPROTO_IP,
                             125 if fam == socket.AF_INET6 else 25, idx)
            except OSError:
                pass
        u.settimeout(1.0)
        tx, q = _dns_query()
        pkt = b"\x00\x00\x00\x01" + socket.inet_aton(dns_server) + struct.pack(">H", 53) + q
        t0 = time.perf_counter()
        deadline = t0 + timeout
        sent = 0
        while time.perf_counter() < deadline:
            if sent < 3 and time.perf_counter() - t0 >= sent * 2:  # UDP 可能丢包:最多发 3 次
                u.sendto(pkt, (host, port)); sent += 1
            try:
                d, _ = u.recvfrom(4096)
            except socket.timeout:
                continue
            if len(d) < 10 or d[0] or d[1]:
                continue
            off = {1: 10, 4: 22}.get(d[3], 7 + d[4] if d[3] == 3 and len(d) > 4 else None)
            inner = d[off:] if off else b""
            if len(inner) >= 12 and struct.unpack(">H", inner[:2])[0] == tx and inner[2] & 0x80:
                rtt = (time.perf_counter() - t0) * 1000
                return {"status": "ok", "text": f"支持 UDP(经中继 {relay} 查 DNS 往返 {rtt:.0f} ms)",
                        "rtt_ms": round(rtt), "relay": relay}
        return {"status": "timeout", "relay": relay,
                "text": f"代理答应了 UDP(中继 {relay}),但 {timeout} 秒内没收到回包:实际不转发 UDP,或本机网络挡了 UDP"}
    except socket.timeout:
        return {"status": "timeout", "text": "连代理超时"}
    except Exception as e:
        return {"status": "error", "text": core.explain(e) if not isinstance(e, ConnectionError) else str(e)}
    finally:
        for s in (u, tcp):
            if s:
                try:
                    s.close()
                except Exception:
                    pass


# 有的代理商 UDP 走另一个端口(同一套账密)。PROXY_TEST_UDP_PORTS="8886:8887,1080:1081" 表示:
# 8886 端口不支持 UDP 时,换 8887 再测一次。
UDP_PORT_FOR = {}
for _pair in (os.environ.get("PROXY_TEST_UDP_PORTS") or "").replace(" ", "").split(","):
    if ":" in _pair:
        try:
            _a, _b = _pair.split(":", 1); UDP_PORT_FOR[int(_a)] = int(_b)
        except ValueError:
            pass


def udp_auto(proxy_line, timeout=8):
    """先按原端口测;不支持且配置了备用 UDP 端口(PROXY_TEST_UDP_PORTS)时,换端口再测一次。"""
    r = udp(proxy_line, timeout)
    try:
        px = core.parse_proxy(proxy_line)
    except ValueError:
        return r
    alt = UDP_PORT_FOR.get(int(px.port))
    if r.get("status") == "ok" or not alt:
        return r
    r2 = udp(f"{px.host}:{alt}:{px.user or ''}:{px.password or ''}" if px.user else f"{px.host}:{alt}", timeout)
    if r2.get("status") == "ok":
        r2["text"] = r2["text"].replace("支持 UDP(", f"支持 UDP(走 {alt} 端口,{px.port} 端口不转发 UDP;", 1)
        r2["port"] = alt
        return r2
    return r


def audit(payload):
    """payload: {proxy, ip?, cc?, udp?}。ip 没给就先测出口 IP。udp 默认测(SOCKS5 不通时会写明原因)。"""
    line = str(payload.get("proxy") or "").strip()
    ip, cc = str(payload.get("ip") or "").strip(), str(payload.get("cc") or "").strip()
    out = {}
    uf = _POOL.submit(udp_auto, line) if line and payload.get("udp", True) else None
    if not ip and line:
        import proxy_web  # 延迟导入,避免循环
        t = proxy_web.run_test({"proxy": line, "timeout": 10})
        ex = t.get("exit") or {}
        ip, cc = ex.get("ip", ""), cc or ex.get("country", "")
        if not ip:
            out["error"] = t.get("verdict_text") or "代理没连通,拿不到出口 IP"
    if ip:
        try:
            out["reg"] = registry(ip, cc)
        except ValueError as e:
            out["reg"] = {"error": str(e)}
    if uf:
        try:
            out["udp"] = uf.result(timeout=30)
        except Exception as e:
            out["udp"] = {"status": "error", "text": ip_quality._errtext(e)}
    out["at"] = time.strftime("%Y-%m-%d %H:%M")
    return out


if __name__ == "__main__":
    import sys
    print(json.dumps(audit({"proxy": sys.argv[1]} if len(sys.argv) > 1 else {"ip": "1.34.0.10", "udp": False}),
                     ensure_ascii=False, indent=2))
