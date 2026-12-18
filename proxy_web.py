#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
代理测试台 —— 本地网页版(纯标准库,启动后自动打开浏览器)

用法:
    python3 proxy_web.py               # 启动并自动打开浏览器
    python3 proxy_web.py --port 8000   # 指定端口
    python3 proxy_web.py --no-browser  # 只启动服务,不自动开浏览器

依赖同目录下的 proxy_test.py(共用解析与请求逻辑)。
"""

import argparse
import collections
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# 嵌入式 Python(runtime-win)是隔离模式,不会自动把脚本目录加进 sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import proxy_test as core
import team
import unlock_check
import ip_quality
import egress_check
import isp_audit

unlock_check.EXTRA_SITES = team.custom_sites

DEFAULT_PORT = 7799

# ISO 3166 国家/地区代码 → 中文名
COUNTRY_CN = {
    "AD": "安道尔", "AE": "阿联酋", "AF": "阿富汗", "AG": "安提瓜和巴布达", "AI": "安圭拉",
    "AL": "阿尔巴尼亚", "AM": "亚美尼亚", "AO": "安哥拉", "AQ": "南极洲", "AR": "阿根廷",
    "AS": "美属萨摩亚", "AT": "奥地利", "AU": "澳大利亚", "AW": "阿鲁巴", "AX": "奥兰群岛",
    "AZ": "阿塞拜疆", "BA": "波黑", "BB": "巴巴多斯", "BD": "孟加拉国", "BE": "比利时",
    "BF": "布基纳法索", "BG": "保加利亚", "BH": "巴林", "BI": "布隆迪", "BJ": "贝宁",
    "BL": "圣巴泰勒米", "BM": "百慕大", "BN": "文莱", "BO": "玻利维亚", "BQ": "荷兰加勒比区",
    "BR": "巴西", "BS": "巴哈马", "BT": "不丹", "BW": "博茨瓦纳", "BY": "白俄罗斯",
    "BZ": "伯利兹", "CA": "加拿大", "CC": "科科斯群岛", "CD": "刚果(金)", "CF": "中非",
    "CG": "刚果(布)", "CH": "瑞士", "CI": "科特迪瓦", "CK": "库克群岛", "CL": "智利",
    "CM": "喀麦隆", "CN": "中国", "CO": "哥伦比亚", "CR": "哥斯达黎加", "CU": "古巴",
    "CV": "佛得角", "CW": "库拉索", "CX": "圣诞岛", "CY": "塞浦路斯", "CZ": "捷克",
    "DE": "德国", "DJ": "吉布提", "DK": "丹麦", "DM": "多米尼克", "DO": "多米尼加",
    "DZ": "阿尔及利亚", "EC": "厄瓜多尔", "EE": "爱沙尼亚", "EG": "埃及", "EH": "西撒哈拉",
    "ER": "厄立特里亚", "ES": "西班牙", "ET": "埃塞俄比亚", "FI": "芬兰", "FJ": "斐济",
    "FK": "福克兰群岛", "FM": "密克罗尼西亚", "FO": "法罗群岛", "FR": "法国", "GA": "加蓬",
    "GB": "英国", "GD": "格林纳达", "GE": "格鲁吉亚", "GF": "法属圭亚那", "GG": "根西",
    "GH": "加纳", "GI": "直布罗陀", "GL": "格陵兰", "GM": "冈比亚", "GN": "几内亚",
    "GP": "瓜德罗普", "GQ": "赤道几内亚", "GR": "希腊", "GT": "危地马拉", "GU": "关岛",
    "GW": "几内亚比绍", "GY": "圭亚那", "HK": "中国香港", "HN": "洪都拉斯", "HR": "克罗地亚",
    "HT": "海地", "HU": "匈牙利", "ID": "印度尼西亚", "IE": "爱尔兰", "IL": "以色列",
    "IM": "马恩岛", "IN": "印度", "IO": "英属印度洋领地", "IQ": "伊拉克", "IR": "伊朗",
    "IS": "冰岛", "IT": "意大利", "JE": "泽西", "JM": "牙买加", "JO": "约旦",
    "JP": "日本", "KE": "肯尼亚", "KG": "吉尔吉斯斯坦", "KH": "柬埔寨", "KI": "基里巴斯",
    "KM": "科摩罗", "KN": "圣基茨和尼维斯", "KP": "朝鲜", "KR": "韩国", "KW": "科威特",
    "KY": "开曼群岛", "KZ": "哈萨克斯坦", "LA": "老挝", "LB": "黎巴嫩", "LC": "圣卢西亚",
    "LI": "列支敦士登", "LK": "斯里兰卡", "LR": "利比里亚", "LS": "莱索托", "LT": "立陶宛",
    "LU": "卢森堡", "LV": "拉脱维亚", "LY": "利比亚", "MA": "摩洛哥", "MC": "摩纳哥",
    "MD": "摩尔多瓦", "ME": "黑山", "MF": "法属圣马丁", "MG": "马达加斯加", "MH": "马绍尔群岛",
    "MK": "北马其顿", "ML": "马里", "MM": "缅甸", "MN": "蒙古", "MO": "中国澳门",
    "MP": "北马里亚纳群岛", "MQ": "马提尼克", "MR": "毛里塔尼亚", "MS": "蒙特塞拉特",
    "MT": "马耳他", "MU": "毛里求斯", "MV": "马尔代夫", "MW": "马拉维", "MX": "墨西哥",
    "MY": "马来西亚", "MZ": "莫桑比克", "NA": "纳米比亚", "NC": "新喀里多尼亚", "NE": "尼日尔",
    "NF": "诺福克岛", "NG": "尼日利亚", "NI": "尼加拉瓜", "NL": "荷兰", "NO": "挪威",
    "NP": "尼泊尔", "NR": "瑙鲁", "NU": "纽埃", "NZ": "新西兰", "OM": "阿曼",
    "PA": "巴拿马", "PE": "秘鲁", "PF": "法属波利尼西亚", "PG": "巴布亚新几内亚",
    "PH": "菲律宾", "PK": "巴基斯坦", "PL": "波兰", "PM": "圣皮埃尔和密克隆",
    "PR": "波多黎各", "PS": "巴勒斯坦", "PT": "葡萄牙", "PW": "帕劳", "PY": "巴拉圭",
    "QA": "卡塔尔", "RE": "留尼汪", "RO": "罗马尼亚", "RS": "塞尔维亚", "RU": "俄罗斯",
    "RW": "卢旺达", "SA": "沙特阿拉伯", "SB": "所罗门群岛", "SC": "塞舌尔", "SD": "苏丹",
    "SE": "瑞典", "SG": "新加坡", "SH": "圣赫勒拿", "SI": "斯洛文尼亚", "SK": "斯洛伐克",
    "SL": "塞拉利昂", "SM": "圣马力诺", "SN": "塞内加尔", "SO": "索马里", "SR": "苏里南",
    "SS": "南苏丹", "ST": "圣多美和普林西比", "SV": "萨尔瓦多", "SX": "荷属圣马丁",
    "SY": "叙利亚", "SZ": "斯威士兰", "TC": "特克斯和凯科斯群岛", "TD": "乍得", "TG": "多哥",
    "TH": "泰国", "TJ": "塔吉克斯坦", "TK": "托克劳", "TL": "东帝汶", "TM": "土库曼斯坦",
    "TN": "突尼斯", "TO": "汤加", "TR": "土耳其", "TT": "特立尼达和多巴哥", "TV": "图瓦卢",
    "TW": "中国台湾", "TZ": "坦桑尼亚", "UA": "乌克兰", "UG": "乌干达", "US": "美国",
    "UY": "乌拉圭", "UZ": "乌兹别克斯坦", "VA": "梵蒂冈", "VC": "圣文森特和格林纳丁斯",
    "VE": "委内瑞拉", "VG": "英属维尔京群岛", "VI": "美属维尔京群岛", "VN": "越南",
    "VU": "瓦努阿图", "WF": "瓦利斯和富图纳", "WS": "萨摩亚", "YE": "也门", "YT": "马约特",
    "ZA": "南非", "ZM": "赞比亚", "ZW": "津巴布韦",
}


def builtin_token():
    return getattr(core, "DEFAULT_IPINFO_TOKEN", "").strip()


def effective_token(payload):
    return str(payload.get("token") or "").strip() or builtin_token()


# ──────────────────────────── 协议探测 ────────────────────────────

class Socks5AuthError(Exception):
    pass


def _recvn(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionResetError("连接被对方关闭")
        buf += chunk
    return buf


def _geo_from_ipinfo(d):
    """把 ipinfo 的返回整理成 {ip, cn, en, org}(cn 用国家代码表翻译)。"""
    if not isinstance(d, dict) or not d.get("ip"):
        return None
    code = d.get("country") or ""
    en = ", ".join(x for x in (d.get("city"), d.get("region"), code) if x)
    return {"ip": d.get("ip"), "cn": COUNTRY_CN.get(code, code), "en": en,
            "org": d.get("org") or ""}


def _probe_http(px, timeout, ssl_ctx):
    """HTTP 转发模式:先请求 ip-api(顺便拿出口归属地);ip-api 打不开时换 example.com 再试,
    免得只是 ip-api 屏蔽了这个 IP 就误判成 HTTP 不通。"""
    try:
        r = _probe_http_ipapi(px, timeout, ssl_ctx)
    except Exception as e:
        r = {"ok": False, "ms": 0, "error": core.explain(e), "auth": "407" in str(e)}
    if r["ok"] or r.get("auth"):
        return r
    t0 = time.perf_counter()
    try:
        status, reason, body, _ = core.fetch_via_proxy(px, "http://example.com/", timeout, ssl_ctx)
    except Exception:
        return r
    if 200 <= status < 400 and b"Example Domain" in body:
        return {"ok": True, "ms": (time.perf_counter() - t0) * 1000, "exit": None}
    return r


def _probe_http_ipapi(px, timeout, ssl_ctx):
    t0 = time.perf_counter()
    url = ("http://ip-api.com/json/?lang=zh-CN"
           "&fields=status,message,country,regionName,city,timezone,isp,query")
    status, reason, body, _ = core.fetch_via_proxy(px, url, timeout, ssl_ctx)
    ms = (time.perf_counter() - t0) * 1000
    if status == 407:
        return {"ok": False, "ms": ms, "error": "代理认证失败(HTTP 407)", "auth": True}
    if 200 <= status < 400:
        geo = None
        try:
            d = json.loads(body.decode("utf-8", "replace"))
        except ValueError:
            return {"ok": False, "ms": ms,
                    "error": "代理返回了非预期内容,HTTP 转发可能被劫持"}
        if isinstance(d, dict) and d.get("status") == "success":
            loc = " ".join(str(x) for x in
                           (d.get("country"), d.get("regionName"), d.get("city")) if x)
            geo = {"ip": d.get("query"), "cn": loc, "en": "", "org": d.get("isp") or ""}
        return {"ok": True, "ms": ms, "exit": geo}
    return {"ok": False, "ms": ms, "error": f"HTTP {status} {reason}"}


def _probe_https(px, timeout, ssl_ctx):
    """HTTPS 隧道模式:CONNECT + TLS 请求 ipinfo。"""
    t0 = time.perf_counter()
    status, reason, body, _ = core.fetch_via_proxy(
        px, "https://ipinfo.io/json", timeout, ssl_ctx)
    ms = (time.perf_counter() - t0) * 1000
    if status == 200:
        try:
            geo = _geo_from_ipinfo(json.loads(body.decode("utf-8", "replace")))
        except ValueError:
            geo = None
        return {"ok": True, "ms": ms, "exit": geo}
    if status == 407:
        return {"ok": False, "ms": ms, "error": "代理认证失败(HTTP 407)", "auth": True}
    return {"ok": False, "ms": ms, "error": f"HTTP {status} {reason}"}


def _probe_socks5(px, timeout, ssl_ctx):
    """SOCKS5 模式:手动握手 + 帐密认证 + CONNECT ipinfo.io:443 + TLS 请求。"""
    t0 = time.perf_counter()
    s = socket.create_connection((px.host, px.port), timeout=timeout)
    try:
        s.settimeout(timeout)
        methods = b"\x00\x02" if px.user else b"\x00"
        s.sendall(b"\x05" + bytes([len(methods)]) + methods)
        ver, method = _recvn(s, 2)
        if ver != 5:
            raise ValueError("该端口不提供 SOCKS5 服务")
        if method == 0xFF:
            raise Socks5AuthError("SOCKS5 服务器拒绝了所有认证方式")
        if method == 0x02:
            u = (px.user or "").encode("utf-8")[:255]
            pw = (px.password or "").encode("utf-8")[:255]
            s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(pw)]) + pw)
            _av, astat = _recvn(s, 2)
            if astat != 0:
                raise Socks5AuthError("SOCKS5 认证失败:用户名或密码不对")
        elif method != 0x00:
            raise ValueError(f"SOCKS5 认证方式不支持(0x{method:02x})")
        host = b"ipinfo.io"
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host
                  + (443).to_bytes(2, "big"))
        rep = _recvn(s, 4)
        if rep[1] != 0x00:
            reasons = {1: "一般性失败", 2: "规则不允许", 3: "网络不可达", 4: "主机不可达",
                       5: "连接被拒绝", 6: "TTL 超时", 7: "命令不支持", 8: "地址类型不支持"}
            raise ValueError("SOCKS5 无法连到目标:"
                             + reasons.get(rep[1], f"错误码 {rep[1]}"))
        atyp = rep[3]
        if atyp == 0x01:
            _recvn(s, 6)
        elif atyp == 0x03:
            _recvn(s, _recvn(s, 1)[0] + 2)
        elif atyp == 0x04:
            _recvn(s, 18)
        tls = ssl_ctx.wrap_socket(s, server_hostname="ipinfo.io")
        s = tls
        tls.sendall(b"GET /json HTTP/1.0\r\nHost: ipinfo.io\r\n"
                    b"User-Agent: proxy-tester/3.0\r\nAccept: application/json\r\n"
                    b"Connection: close\r\n\r\n")
        buf = b""
        while len(buf) < 262144:
            chunk = tls.recv(8192)
            if not chunk:
                break
            buf += chunk
        head, _, body = buf.partition(b"\r\n\r\n")
        first = head.split(b"\r\n", 1)[0].split()
        status = int(first[1]) if len(first) >= 2 and first[1].isdigit() else 0
        ms = (time.perf_counter() - t0) * 1000
        if 200 <= status < 400:
            geo = None
            try:
                geo = _geo_from_ipinfo(json.loads(body.decode("utf-8", "replace")))
            except ValueError:
                pass
            return {"ok": True, "ms": ms, "exit": geo}
        return {"ok": False, "ms": ms, "error": f"隧道建立成功但请求失败 HTTP {status}"}
    finally:
        try:
            s.close()
        except OSError:
            pass


def _run_probe(fn, px, timeout, ssl_ctx):
    t0 = time.perf_counter()
    try:
        return fn(px, timeout, ssl_ctx)
    except Socks5AuthError as e:
        return {"ok": False, "ms": (time.perf_counter() - t0) * 1000,
                "error": str(e), "auth": True}
    except Exception as e:
        return {"ok": False, "ms": (time.perf_counter() - t0) * 1000,
                "error": core.explain(e), "auth": "407" in str(e)}


# ──────────────────────────── 代理测试 ────────────────────────────

def run_test(payload):
    """测一条代理:解析 → 连接 → HTTP/HTTPS/SOCKS5 并发探测 →(选填)指定网站。"""
    line = str(payload.get("proxy") or "").strip()
    try:
        timeout = float(payload.get("timeout") or 10)
    except (TypeError, ValueError):
        timeout = 10
    timeout = min(max(timeout, 2), 60)

    targets = []
    dropped = []
    for t in (payload.get("targets") or [])[:10]:
        raw = str(t).strip()
        if not raw:
            continue
        try:
            t2 = raw
            if urllib.parse.urlsplit(t2).scheme not in ("http", "https"):
                t2 = "https://" + t2
            if urllib.parse.urlsplit(t2).hostname:
                targets.append(t2)
            else:
                dropped.append(raw)
        except ValueError:
            dropped.append(raw)

    res = {"input": line, "steps": [], "targets": [], "exit": None,
           "verdict": "fail", "verdict_text": ""}
    t_start = time.perf_counter()

    try:
        px = core.parse_proxy(line)
    except ValueError as e:
        res["verdict"] = "bad-input"
        res["verdict_text"] = f"格式不对:{e}"
        return res
    res["proxy"] = f"{px.host}:{px.port}"
    res["auth_source"] = px.auth_source

    # 1. DNS 解析
    t0 = time.perf_counter()
    try:
        infos = socket.getaddrinfo(px.host, px.port, type=socket.SOCK_STREAM)
        ips = sorted({i[4][0] for i in infos})
        res["steps"].append({"key": "dns", "ok": True,
                             "ms": (time.perf_counter() - t0) * 1000,
                             "info": ips[0] + (" 等" if len(ips) > 1 else "")})
    except Exception as e:
        res["steps"].append({"key": "dns", "ok": False,
                             "ms": (time.perf_counter() - t0) * 1000,
                             "error": core.explain(e)})
        res["verdict_text"] = core.explain(e)
        return res

    # 2. TCP 连接
    t0 = time.perf_counter()
    try:
        s = socket.create_connection((px.host, px.port), timeout=timeout)
        s.close()
        res["steps"].append({"key": "tcp", "ok": True,
                             "ms": (time.perf_counter() - t0) * 1000})
    except Exception as e:
        res["steps"].append({"key": "tcp", "ok": False,
                             "ms": (time.perf_counter() - t0) * 1000,
                             "error": core.explain(e)})
        res["verdict_text"] = core.explain(e)
        return res

    # 3. 三种协议并发探测
    ssl_ctx = ssl.create_default_context()
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = [("http", ex.submit(_run_probe, _probe_http, px, timeout, ssl_ctx)),
                ("https", ex.submit(_run_probe, _probe_https, px, timeout, ssl_ctx)),
                ("socks5", ex.submit(_run_probe, _probe_socks5, px, timeout, ssl_ctx))]
        probes = {k: f.result() for k, f in futs}

    ok_list = []
    auth_any = False
    for key in ("http", "https", "socks5"):
        p = probes[key]
        step = {"key": key, "ok": bool(p.get("ok")), "ms": p.get("ms")}
        if p.get("error"):
            step["error"] = p["error"]
        if p.get("auth"):
            step["auth"] = True
        res["steps"].append(step)
        if p.get("ok"):
            ok_list.append(key)
        if p.get("auth"):
            auth_any = True

    # 出口信息:HTTPS > SOCKS5 > HTTP
    for key in ("https", "socks5", "http"):
        if probes[key].get("exit"):
            res["exit"] = probes[key]["exit"]
            break

    # 4. 用户指定的网站(填了才测)
    target_ok = 0
    tested_web = False
    total_targets = len(targets) + len(dropped)
    if total_targets:
        for d in dropped:
            res["targets"].append({"url": d, "ok": False,
                                   "error": "网址格式不对,未测试"})
        if targets and ("http" in ok_list or "https" in ok_list):
            tested_web = True
            for url in targets:
                try:
                    status, reason, body, ms = core.fetch_via_proxy(
                        px, url, timeout, ssl_ctx)
                    good = 200 <= status < 400
                    item = {"url": url, "ok": good, "status": status, "ms": ms}
                    if good:
                        target_ok += 1
                    else:
                        item["error"] = f"HTTP {status} {reason}"
                    res["targets"].append(item)
                except Exception as e:
                    res["targets"].append({"url": url, "ok": False,
                                           "error": core.explain(e)})
            res["steps"].append({"key": "web", "ok": target_ok > 0,
                                 "info": f"{target_ok}/{total_targets}"})
        else:
            for url in targets:
                res["targets"].append({"url": url, "ok": False,
                                       "error": "HTTP/HTTPS 协议不通,未测试"})
            res["steps"].append({"key": "web", "skipped": True, "info": "未测试"})

    # 结论
    proto_name = {"http": "HTTP", "https": "HTTPS", "socks5": "SOCKS5"}
    bad_list = [k for k in ("http", "https", "socks5") if k not in ok_list]
    if auth_any and not ok_list:
        res["verdict"] = "auth-fail"
        res["verdict_text"] = "认证失败,请核对用户名和密码"
    elif len(ok_list) == 3:
        res["verdict"] = "full"
        res["verdict_text"] = "HTTP / HTTPS / SOCKS5 全部可用"
    elif ok_list:
        res["verdict"] = "partial"
        res["verdict_text"] = ("可用:" + "、".join(proto_name[k] for k in ok_list)
                               + ";不通:" + "、".join(proto_name[k] for k in bad_list))
    else:
        first_err = next((s.get("error") for s in res["steps"] if s.get("error")), None)
        res["verdict"] = "fail"
        res["verdict_text"] = "三种协议都不通" + (f" —— {first_err}" if first_err else "")

    if total_targets:
        if tested_web and target_ok == 0 and ok_list:
            res["verdict"] = "exit-blocked"
            res["verdict_text"] += ";填写的网站都访问失败,出口可能被目标站封锁"
        elif tested_web:
            res["verdict_text"] += f";网站访问 {target_ok}/{total_targets}"
        elif not targets:
            res["verdict_text"] += ";指定网站格式不对,未测试"
        else:
            res["verdict_text"] += ";指定网站未测试,HTTP/HTTPS 不通"

    res["total_ms"] = (time.perf_counter() - t_start) * 1000
    return res


# ──────────────────────────── IP 归属地 ────────────────────────────

_IP_CACHE = collections.OrderedDict()
_IP_CACHE_LOCK = threading.Lock()
_IP_CACHE_MAX = 512


def _cache_get(key):
    with _IP_CACHE_LOCK:
        hit = _IP_CACHE.get(key)
        if hit is not None:
            _IP_CACHE.move_to_end(key)
            return dict(hit)
    return None


def _cache_put(key, data):
    with _IP_CACHE_LOCK:
        _IP_CACHE[key] = dict(data)
        _IP_CACHE.move_to_end(key)
        while len(_IP_CACHE) > _IP_CACHE_MAX:
            _IP_CACHE.popitem(last=False)


# ipinfo 直连不可达时的熔断:90 秒内直接走备用源
_IPINFO_DOWN_UNTIL = 0.0

# ip-api 免费档限 45 次/分,主动限速到 40 次/分
_IPAPI_LOCK = threading.Lock()
_IPAPI_TIMES = collections.deque()


def _ipapi_throttle():
    while True:
        with _IPAPI_LOCK:
            now = time.time()
            while _IPAPI_TIMES and now - _IPAPI_TIMES[0] > 60:
                _IPAPI_TIMES.popleft()
            if len(_IPAPI_TIMES) < 40:
                _IPAPI_TIMES.append(now)
                return
            wait = 60 - (now - _IPAPI_TIMES[0]) + 0.1
        time.sleep(min(wait, 5))


def _ip_api_query(ip, timeout):
    """直连 ip-api(中文),返回原始 dict。带限速。"""
    _ipapi_throttle()
    url = ("http://ip-api.com/json/" + urllib.parse.quote(ip)
           + "?lang=zh-CN&fields=status,message,country,countryCode,regionName,city,timezone,isp,query,proxy,hosting,mobile")
    req = urllib.request.Request(url, headers={
        "User-Agent": "proxy-tester/3.0", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        if e.code == 429:
            raise ValueError("备用源暂时限流,约 1 分钟后重试")
        raise
    if not isinstance(d, dict):
        raise ValueError("返回数据异常")
    return d


def _risk_from(z):
    """ip-api 的代理/机房/移动标记。proxy=被标为代理、VPN 或 Tor 出口。"""
    if not isinstance(z, dict) or z.get("status") != "success":
        return None
    return {"proxy": bool(z.get("proxy")), "hosting": bool(z.get("hosting")),
            "mobile": bool(z.get("mobile")), "source": "ip-api.com"}


def _ipapi_geo(z):
    """ip-api 的位置(给多库地区对比用)。"""
    if not isinstance(z, dict) or z.get("status") != "success":
        return None
    return {"cc": z.get("countryCode") or "", "country": z.get("country") or "",
            "region": z.get("regionName") or "", "city": z.get("city") or ""}


def _ip_api_fallback(ip, timeout):
    """ipinfo 全部失败时的免费备用源。"""
    d = _ip_api_query(ip, timeout)
    if d.get("status") != "success":
        msg = (d.get("message") or "").lower()
        if msg in ("private range", "reserved range"):
            return {"ip": d.get("query") or ip, "bogon": True, "_source": "ip-api"}
        if msg == "invalid query":
            raise ValueError("不是合法的 IP 地址")
        raise ValueError(d.get("message") or "查询失败")
    return {"ip": d.get("query") or ip, "city": d.get("city"),
            "region": d.get("regionName"), "country": d.get("country"),
            "org": d.get("isp"), "timezone": d.get("timezone"), "_source": "ip-api",
            "risk": _risk_from(d), "ipapi_geo": _ipapi_geo(d)}


def _enrich_cn(data, timeout):
    """补充中英双语位置:loc_cn / loc_en。中文城市来自 ip-api,失败则只翻译国家。"""
    if not isinstance(data, dict) or data.get("bogon"):
        return data
    src = data.get("_source")
    if src == "ip-api":
        data["loc_cn"] = " ".join(str(x) for x in
                                  (data.get("country"), data.get("region"),
                                   data.get("city")) if x)
        data["loc_en"] = ""
        return data
    if src == "lite":
        code = data.get("country_code") or ""
        data["loc_cn"] = COUNTRY_CN.get(code, code)
        data["loc_en"] = ", ".join(str(x) for x in (data.get("country"), code) if x)
        if data.get("ip"):
            try:
                z = _ip_api_query(data["ip"], min(timeout, 5))
                data["risk"] = _risk_from(z)
                data["ipapi_geo"] = _ipapi_geo(z)
            except Exception:
                pass
        return data
    # 标准接口:country 是两位代码
    code = data.get("country") or ""
    data["loc_en"] = ", ".join(str(x) for x in
                               (data.get("city"), data.get("region"), code) if x)
    data["loc_cn"] = COUNTRY_CN.get(code, code)
    ip = data.get("ip")
    if ip:
        try:
            z = _ip_api_query(ip, min(timeout, 5))
            data["risk"] = _risk_from(z)
            data["ipapi_geo"] = _ipapi_geo(z)
            if z.get("status") == "success":
                # 国家用内置简体对照表(ip-api 偶尔返回繁体),省市用 ip-api 的中文
                parts = [data["loc_cn"] or z.get("country"),
                         z.get("regionName"), z.get("city")]
                data["loc_cn"] = " ".join(str(x) for x in parts if x)
        except Exception:
            pass
    return data


def lookup_ip(payload):
    """查 IP 归属地:ipinfo 标准 → Lite → 备用源,双语显示,带缓存和熔断。"""
    global _IPINFO_DOWN_UNTIL
    ip = str(payload.get("ip") or "").strip()
    if ip and not re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+", ip):
        try:  # 代理域名先解析成 IP 再查归属地
            ip = socket.gethostbyname(ip)
        except OSError:
            return {"ip": ip, "error": "域名解析失败"}
    token = effective_token(payload)
    try:
        timeout = min(max(float(payload.get("timeout") or 10), 2), 30)
    except (TypeError, ValueError):
        timeout = 10

    cache_key = (ip, token)
    if ip:
        hit = _cache_get(cache_key)
        if hit is not None:
            hit["_cached"] = True
            return hit

    quoted = urllib.parse.quote(ip)
    attempts = []
    if token:
        qt = urllib.parse.quote(token)
        attempts.append(("standard",
                         f"https://ipinfo.io/{quoted}/json?token={qt}" if ip
                         else f"https://ipinfo.io/json?token={qt}"))
        attempts.append(("lite",
                         f"https://api.ipinfo.io/lite/{quoted or 'me'}?token={qt}"))
    else:
        attempts.append(("standard",
                         f"https://ipinfo.io/{quoted}/json" if ip
                         else "https://ipinfo.io/json"))

    errors = []
    if time.time() < _IPINFO_DOWN_UNTIL:
        attempts = []
        errors.append("ipinfo 暂时不可达,直接使用备用源")
    ipinfo_timeout = min(timeout, 5)
    for src, url in attempts:
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "proxy-tester/3.0", "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=ipinfo_timeout) as r:
                data = json.loads(r.read().decode("utf-8", "replace"))
            if not isinstance(data, dict):
                data = {}
            data["_source"] = src
            if not data.get("ip"):
                data["ip"] = ip
            data = _enrich_cn(data, timeout)
            if ip:
                _cache_put(cache_key, data)
            return data
        except urllib.error.HTTPError as e:
            name = "标准接口" if src == "standard" else "Lite 接口"
            if e.code == 429:
                errors.append(f"{name}:免费额度已用完")
            elif e.code in (401, 403):
                errors.append(f"{name}:token 无效或没有权限")
            elif e.code == 404:
                errors.append(f"{name}:不是合法的 IP 地址")
            else:
                errors.append(f"{name}:HTTP {e.code}")
        except Exception as e:
            name = "标准接口" if src == "standard" else "Lite 接口"
            if (isinstance(e, (socket.timeout, TimeoutError))
                    or "timed out" in str(e).lower()):
                _IPINFO_DOWN_UNTIL = time.time() + 90
                errors.append(f"{name}:连接超时")
            elif isinstance(e, urllib.error.URLError):
                _IPINFO_DOWN_UNTIL = time.time() + 90
                errors.append(f"{name}:连不上({e.reason})")
            else:
                errors.append(f"{name}:{core.explain(e)}")

    # ipinfo 所有途径都失败:换免费备用源
    try:
        data = _enrich_cn(_ip_api_fallback(ip, timeout), timeout)
        if ip:
            _cache_put(cache_key, data)
        return data
    except Exception as e:
        if (isinstance(e, (socket.timeout, TimeoutError))
                or "timed out" in str(e).lower()):
            errors.append("备用源 ip-api:连接超时")
        else:
            errors.append(f"备用源 ip-api:{core.explain(e)}")
    return {"ip": ip, "error": ";".join(errors) or "查询失败"}


# ──────────────────────────── HTTP 服务 ────────────────────────────

# 团队版(--server):要登录;本机版:不用登录,数据记在本机账号下
TEAM = {"on": False}
LOCAL_USER = {"id": 0, "username": "本机", "is_admin": 1}
COOKIE = "pt_session"


def _public_host(host):
    """团队版里只允许连公网地址,防止有人借工具探测公司内网。"""
    import ipaddress
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return True  # 解析不了交给后面的步骤报错
    for i in infos:
        ip = ipaddress.ip_address(i[4][0].split("%")[0])
        if ip in ipaddress.ip_network("198.18.0.0/15"):
            continue  # Clash / 小火箭的 fake-ip 段,不是真实内网
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified):
            return False
    return True


def _check_targets(payload):
    if not TEAM["on"]:
        return None
    hosts = []
    if payload.get("proxy"):
        try:
            hosts.append(core.parse_proxy(str(payload["proxy"])).host)
        except ValueError:
            pass
    for t in payload.get("targets") or []:
        t = str(t).strip()
        if t:
            hosts.append(urllib.parse.urlsplit(t if "://" in t else "https://" + t).hostname or "")
    if payload.get("url"):
        u = str(payload["url"])
        hosts.append(urllib.parse.urlsplit(u if "://" in u else "https://" + u).hostname or "")
    bad = [h for h in hosts if h and not _public_host(h)]
    return f"不允许访问内网地址:{'、'.join(bad)}" if bad else None


# ── 团队版开放的 API(同事接进自己的 AI / 程序):远程 MCP + HTTP 接口,凭 API 密钥访问 ──
API_LIMITS = {"minute": 30, "day": 2000, "heavy_minute": 6}  # heavy = 网站解锁 / 测速 / 出口一致性
API_HEAVY = {"test_unlock", "test_speed", "check_egress", "check_native_udp", "unlock", "speed", "egress", "isp"}
_API_RATE = {}
_API_RATE_LOCK = threading.Lock()


def _api_rate_ok(kid, heavy):
    now = time.time()
    with _API_RATE_LOCK:
        d = _API_RATE.setdefault(kid, {"m": [], "h": [], "day": time.strftime("%Y%m%d"), "n": 0})
        if d["day"] != time.strftime("%Y%m%d"):
            d.update(day=time.strftime("%Y%m%d"), n=0)
        d["m"] = [t for t in d["m"] if now - t < 60]
        d["h"] = [t for t in d["h"] if now - t < 60]
        if d["n"] >= API_LIMITS["day"]:
            return "今天的调用次数已用完(%d 次),明天再试" % API_LIMITS["day"]
        if len(d["m"]) >= API_LIMITS["minute"]:
            return "调用太频繁:每分钟最多 %d 次" % API_LIMITS["minute"]
        if heavy and len(d["h"]) >= API_LIMITS["heavy_minute"]:
            return "网站解锁 / 测速 / 出口一致性比较耗资源,每分钟最多 %d 次" % API_LIMITS["heavy_minute"]
        d["m"].append(now); d["n"] += 1
        if heavy:
            d["h"].append(now)
    return None


def _api_check_args(a):
    """团队版:代理和目标网址都只允许公网地址。"""
    for k in ("proxy", "ip"):
        if a.get(k):
            bad = _check_targets({"proxy": a[k]})
            if bad:
                return bad
    for p_ in a.get("proxies") or []:
        bad = _check_targets({"proxy": p_})
        if bad:
            return bad
    return _check_targets({"targets": list(a.get("targets") or []) + list(a.get("urls") or [])
                           + ([a["url"]] if a.get("url") else [])})


def _api_target(a):
    """记录里写测的是什么(代理只记主机,不记账密)。"""
    hosts = []
    for x in [a.get("proxy"), a.get("ip")] + list(a.get("proxies") or []) + list(a.get("ips") or []):
        if x:
            try:
                hosts.append(core.parse_proxy(str(x)).host)
            except ValueError:
                hosts.append(str(x)[:40])
    extra = list(a.get("sites") or []) + list(a.get("urls") or []) + [a.get("site") or "", a.get("url") or ""]
    return " ".join(hosts[:5]) + ((" → " + ",".join(e for e in extra if e)[:80]) if any(extra) else "")



# ── 库存选段:自己配置的 IP 段库存(data/inventory.json 或 .csv,也可用 PROXY_TEST_INVENTORY 指定文件) ──
def _inventory_path():
    env = os.environ.get("PROXY_TEST_INVENTORY")
    if env:
        return env
    for n in ("inventory.json", "inventory.csv"):
        f = os.path.join(team.DATA_DIR, n)
        if os.path.exists(f):
            return f
    return os.path.join(team.DATA_DIR, "inventory.json")


def _inv_row(rng, region, free=None, cc="", typ="", test_ip=""):
    m = re.fullmatch(r"\s*(\d{1,3}\.\d{1,3}\.\d{1,3})(?:\.0(?:/24)?)?\s*", str(rng or ""))
    if not m:
        return None
    seg = m.group(1)
    try:
        free = None if free is None or str(free).strip() == "" else int(str(free).replace(",", "").strip())
    except ValueError:
        free = None
    return {"ip_segment": seg, "check_ip": (str(test_ip).strip() or seg + ".2"), "region": str(region or "").strip() or "?",
            "ip_free": free, "ip_country_code": str(cc or "").strip().upper(), "type": str(typ or "").strip()}


def inventory_all():
    """库存选段:读自己配置的库存文件。JSON 是对象列表;CSV 每行:段, 地区, 空闲数[, 国家代码][, 类型][, 测试用代理]。"""
    f = _inventory_path()
    if not os.path.exists(f):
        return {"ok": False, "error": "还没有配置库存。在数据目录放一个 inventory.json 或 inventory.csv"
                                      "(或用环境变量 PROXY_TEST_INVENTORY 指定文件),格式见 README「库存选段」", "path": f}
    try:
        with open(f, encoding="utf-8-sig") as fh:
            text = fh.read()
        out = []
        if f.lower().endswith(".json"):
            for x in json.loads(text):
                if isinstance(x, dict):
                    r = _inv_row(x.get("range") or x.get("segment"), x.get("region"), x.get("free"),
                                 x.get("country"), x.get("type"), x.get("test_ip") or "")
                    if r:
                        out.append(r)
        else:
            import csv
            for row in csv.reader(text.splitlines()):
                if not row or row[0].strip().startswith("#"):
                    continue
                row += [""] * (6 - len(row))
                r = _inv_row(row[0], row[1], row[2], row[3], row[4], row[5])
                if r:
                    out.append(r)
    except Exception as e:
        return {"ok": False, "error": f"库存文件读不了:{e}", "path": f}
    if not out:
        return {"ok": False, "error": "库存文件里没有有效的 IP 段", "path": f}
    return {"ok": True, "list": out}


class Handler(BaseHTTPRequestHandler):
    server_version = "ProxyTester/4.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _host_ok(self):
        if TEAM["on"]:
            return True
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        return host in ("127.0.0.1", "localhost", "[::1]", "::1")

    def _send(self, body, ctype, status=200, headers=()):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, status=200, headers=()):
        self._send(json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8", status, headers)

    def _api_key(self, qs=None):
        h = self.headers.get("Authorization") or ""
        raw = h[7:].strip() if h.lower().startswith("bearer ") else (self.headers.get("X-API-Key") or "").strip()
        if not raw and qs:
            raw = (qs.get("key") or [""])[0]
        return team.api_key_by_raw(raw)

    def _handle_api(self, path, payload, qs):
        """/mcp(远程 MCP,JSON-RPC)和 /api/v1/*(普通 HTTP 接口)。"""
        import proxy_mcp
        key = self._api_key(qs)
        if not key:
            if path == "/mcp":
                self._json({"jsonrpc": "2.0", "id": payload.get("id"), "error": {"code": -32001, "message": "缺少或无效的 API 密钥"}}, 401,
                           headers=[("WWW-Authenticate", 'Bearer realm="proxy-tester"')])
            else:
                self._json({"error": "缺少或无效的 API 密钥:请求头加 Authorization: Bearer <密钥>"}, 401)
            return
        if path == "/mcp":
            mid, method = payload.get("id"), payload.get("method")
            if mid is None:  # 通知,不用回内容
                self._send(b"", "application/json", 202)
                return
            if method == "initialize":
                self._json({"jsonrpc": "2.0", "id": mid, "result": {
                    "protocolVersion": (payload.get("params") or {}).get("protocolVersion") or "2025-03-26",
                    "capabilities": {"tools": {}}, "serverInfo": dict(proxy_mcp.SERVER_INFO, name="proxy-checker"),
                    "instructions": ("代理检测:test_proxy 测代理连通性和出口,lookup_ip 查归属地,"
                                     "check_ip_quality 查欺诈分和地区库,test_unlock 测代理能否打开常用网站,"
                                     "test_speed 测速,check_egress 查出口一致性,check_native_udp 判断原生/广播 IP 并实测 SOCKS5 UDP。")}})
                return
            if method == "tools/list":
                self._json({"jsonrpc": "2.0", "id": mid, "result": {"tools": proxy_mcp.TOOLS}})
                return
            if method == "ping":
                self._json({"jsonrpc": "2.0", "id": mid, "result": {}})
                return
            if method != "tools/call":
                self._json({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}})
                return
            prm = payload.get("params") or {}
            name, args = prm.get("name"), dict(prm.get("arguments") or {})
            err = _api_rate_ok(key["id"], name in API_HEAVY) or _api_check_args(args)
            t0 = time.monotonic()
            if err:
                text, is_err = err, True
            else:
                try:
                    text, is_err = proxy_mcp.call_tool(name, args)
                except Exception as e:
                    text, is_err = f"执行出错:{e}", True
            team.log_api_call(key["id"], "mcp:" + str(name), _api_target(args), (time.monotonic() - t0) * 1000, not is_err)
            self._json({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": text}], "isError": bool(is_err)}})
            return
        # ── /api/v1/* ──
        ep = path[len("/api/v1/"):]
        args = dict(payload)
        err = _api_rate_ok(key["id"], ep in API_HEAVY)
        if err:
            self._json({"error": err}, 429)
            return
        bad = _api_check_args(args)
        if bad:
            self._json({"error": bad}, 400)
            return
        t0, ok = time.monotonic(), True
        try:
            if ep == "proxy/test":
                ps = [str(x).strip() for x in (args.get("proxies") or ([args["proxy"]] if args.get("proxy") else [])) if str(x).strip()][:10]
                if not ps:
                    raise ValueError("缺少 proxies(数组)或 proxy")
                tg = [str(t) for t in (args.get("targets") or [])][:3]
                with ThreadPoolExecutor(max_workers=len(ps)) as ex_:
                    res = list(ex_.map(lambda x: run_test({"proxy": x, "targets": tg, "timeout": args.get("timeout") or 10}), ps))
                out = {"results": res}
            elif ep == "ip/lookup":
                ips = [str(x).strip() for x in (args.get("ips") or ([args["ip"]] if args.get("ip") else []))][:20]
                if not ips:
                    raise ValueError("缺少 ips(数组)或 ip")
                with ThreadPoolExecutor(max_workers=min(8, len(ips))) as ex_:
                    out = {"results": list(ex_.map(lambda x: lookup_ip({"ip": x}), ips))}
            elif ep == "ip/quality":
                ip = str(args.get("ip") or "").strip()
                if not ip:
                    raise ValueError("缺少 ip")
                out = ip_quality.quality({"ip": ip, "proxy": args.get("proxy")}, geo_fn=lambda x: lookup_ip({"ip": x}))
            elif ep == "unlock":
                args.update(_raw=True, _budget=110)
                out, is_err = proxy_mcp._call_unlock(args)
                if is_err:
                    raise ValueError(out)
            elif ep == "speed":
                if not args.get("proxy"):
                    raise ValueError("缺少 proxy")
                out = ip_quality.speed({"proxy": args["proxy"], "mode": args.get("mode")})
            elif ep == "egress":
                if not args.get("proxy"):
                    raise ValueError("缺少 proxy")
                out = egress_check.check({"proxy": args["proxy"], "mode": args.get("mode")})
            elif ep == "isp":
                if not args.get("proxy") and not args.get("ip"):
                    raise ValueError("缺少 proxy 或 ip")
                out = isp_audit.audit({k: args.get(k) for k in ("proxy", "ip", "cc", "udp") if args.get(k) is not None})
            elif ep == "sites":
                out = {"sites": [{"id": s_["id"], "name": s_["name"], "group": s_["group"]} for s_ in unlock_check.site_list()]}
            else:
                self._json({"error": "没有这个接口:" + ep}, 404)
                return
            self._json(out)
        except ValueError as e:
            ok = False
            self._json({"error": str(e)}, 400)
        except Exception as e:
            ok = False
            self._json({"error": f"执行出错:{e}"}, 500)
        finally:
            team.log_api_call(key["id"], "v1:" + ep, _api_target(args), (time.monotonic() - t0) * 1000, ok)

    def _token(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE:
                return v
        return ""

    def _user(self):
        if not TEAM["on"]:
            return LOCAL_USER
        return team.user_by_token(self._token())

    def _client_ip(self):
        return (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()

    def _cookie(self, value, max_age):
        secure = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""
        return ("Set-Cookie", f"{COOKIE}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}")

    def do_GET(self):
        if not self._host_ok():
            self._json({"error": "forbidden"}, 403)
            return
        _PING["t"] = time.monotonic()  # 任何请求都算存活证据
        u = urllib.parse.urlsplit(self.path)
        path, qs = u.path, urllib.parse.parse_qs(u.query)
        user = self._user()
        if path == "/":
            page = HTML if user else LOGIN_HTML
            self._send(page.encode("utf-8"), "text/html; charset=utf-8")
            return
        if path == "/api/ping":
            _PING["t"] = time.monotonic()
            self._json({"ok": True})
            return
        if TEAM["on"] and path == "/mcp":
            self._json({"error": "这个 MCP 地址只接受 POST(Streamable HTTP,不提供 SSE 推送)"}, 405, headers=[("Allow", "POST")])
            return
        if TEAM["on"] and path == "/api/v1/sites":
            self._handle_api(path, {}, qs)
            return
        if not user:
            self._json({"error": "请先登录", "login": True}, 401)
            return
        try:
            if path == "/api/me":
                self._json({"user": user, "team": TEAM["on"], "ipqs": bool(ip_quality.env_cfg()["ipqs_key"])})
            elif path == "/api/unlock/sites":
                self._json({"sites": unlock_check.site_list(),
                            "kinds": [{"label": v[0], "reason": v[1], "advice": v[2]}
                                      for k, v in unlock_check.FAIL_KINDS.items() if k != "other"]})
            elif path == "/api/history":
                self._json({"items": team.list_history(user["id"])})
            elif path == "/api/history/get":
                h = team.get_history(user["id"], int((qs.get("id") or ["0"])[0]))
                self._json(h or {"error": "记录不存在"}, 200 if h else 404)
            elif path == "/api/admin/users":
                if not user["is_admin"]:
                    raise PermissionError
                self._json({"users": team.list_users()})
            else:
                self._json({"error": "not found"}, 404)
        except PermissionError:
            self._json({"error": "需要管理员权限"}, 403)

    def do_POST(self):
        if not self._host_ok():
            self._json({"error": "forbidden"}, 403)
            return
        _PING["t"] = time.monotonic()  # 任何请求都算存活证据
        path = urllib.parse.urlsplit(self.path).path
        if "application/json" not in (self.headers.get("Content-Type") or ""):
            self._json({"error": "需要 JSON 请求"}, 415)  # 顺带挡掉跨站表单提交
            return
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 60_000_000:
                raise ValueError
            raw = self.rfile.read(n) if n else b""
            payload = json.loads(raw.decode("utf-8") or "{}")
            if not isinstance(payload, dict):
                raise ValueError
        except Exception:
            self._json({"error": "请求体不是合法 JSON"}, 400)
            return

        if TEAM["on"] and (path == "/mcp" or path.startswith("/api/v1/")):
            self._handle_api(path, payload, urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query))
            return
        if path == "/api/login":
            token, err = team.login(payload.get("username"), payload.get("password"), self._client_ip())
            if err:
                self._json({"error": err}, 401)
            else:
                self._json({"ok": True}, headers=[self._cookie(token, team.SESSION_DAYS * 86400)])
            return
        if path == "/api/logout":
            team.logout(self._token())
            self._json({"ok": True}, headers=[self._cookie("", 0)])
            return
        user = self._user()
        if not user:
            self._json({"error": "请先登录", "login": True}, 401)
            return
        bad = _check_targets(payload)
        if bad:
            self._json({"error": bad}, 400)
            return
        try:
            self._json(self._route(path, payload, user))
        except PermissionError:
            self._json({"error": "需要管理员权限"}, 403)
        except ValueError as e:
            self._json({"error": str(e)}, 400)
        except LookupError:
            self._json({"error": "not found"}, 404)
        except Exception as e:
            self._json({"error": f"服务器内部错误:{e}"}, 500)

    def _route(self, path, p, user):
        admin = bool(user["is_admin"])
        if path == "/api/test":
            return run_test(p)
        if path == "/api/ipinfo":
            return lookup_ip(p)
        if path == "/api/quality":
            r = ip_quality.quality(p, geo_fn=lambda ip: lookup_ip({"ip": ip}))
            gc = r.get("geo_compare") or {}
            gc["country_cn"] = COUNTRY_CN.get(gc.get("country") or "", gc.get("country") or "")
            for x in gc.get("rows") or []:  # 卡片里显示:城市(没有城市就显示中文国家名)
                x["cn"] = COUNTRY_CN.get(x.get("cc") or "", x.get("cc") or "")
                x["place"] = re.sub(r"\s*\(.*?\)", "", x.get("city") or "") or x["cn"]
            return r
        if path == "/api/quality/extra":
            return ip_quality.extra(p, ip_quality.env_cfg())
        if path == "/api/speed":
            return ip_quality.speed(p)
        if path == "/api/egress":
            return egress_check.check(p)
        if path == "/api/isp":
            return isp_audit.audit(p)
        if path == "/api/inventory":
            return inventory_all()
        if path == "/api/unlock/prepare":
            return unlock_check.prepare(p)
        if path == "/api/unlock/site":
            return unlock_check.run_site(p)
        if path == "/api/sites/add":
            return {"id": team.add_custom_site(p.get("url"), p.get("name"), p.get("group"), user["username"])}
        if path == "/api/sites/delete":
            team.delete_custom_site(str(p.get("id")), user)
            return {"ok": True}
        if path == "/api/history/save":
            return {"id": team.save_history(user["id"], p.get("title"), p.get("summary"), p.get("data"))}
        if path == "/api/history/update":
            team.update_history(user["id"], int(p.get("id") or 0), p.get("summary"), p.get("data"))
            return {"ok": True}
        if path == "/api/history/delete":
            team.delete_history(user["id"], int(p.get("id") or 0))
            return {"ok": True}
        if path == "/api/me/password":
            if TEAM["on"]:
                u = team.q("select pw_hash from users where id=?", (user["id"],), one=True)
                if not team._check_pw(p.get("old") or "", u["pw_hash"]):
                    raise ValueError("原密码不对")
                team.set_password(user["id"], p.get("new") or "")
            return {"ok": True, "relogin": TEAM["on"]}
        if not admin:
            raise PermissionError
        if path == "/api/admin/apikeys":
            act = p.get("action")
            if act == "create":
                name = str(p.get("name") or "").strip()
                if not name:
                    raise ValueError("给密钥起个名字,比如「客服 AI」")
                return {"ok": True, "key": team.create_api_key(name, user["username"]), "keys": team.list_api_keys()}
            if act in ("disable", "enable"):
                team.set_api_key_disabled(p.get("id"), act == "disable")
            if act == "delete":
                team.delete_api_key(p.get("id"))
            return {"keys": team.list_api_keys(), "log": team.list_api_log(100), "limits": API_LIMITS}
        if path == "/api/admin/users/create":
            return {"id": team.create_user(p.get("username"), p.get("password"), bool(p.get("is_admin")))}
        if path == "/api/admin/users/password":
            team.set_password(int(p.get("id") or 0), p.get("password") or "")
            return {"ok": True}
        if path == "/api/admin/users/delete":
            if int(p.get("id") or 0) == user["id"]:
                raise ValueError("不能删除自己")
            team.delete_user(int(p.get("id") or 0))
            return {"ok": True}
        raise LookupError


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True
    # 默认排队只有 5 个连接(Windows 上很容易满):页面同时测 9 个站点时会被拒,前面的 HTTPS 网关就回空页
    request_queue_size = 128
    # Windows 上 SO_REUSEADDR 会允许绑到正被占用的端口,必须关掉才能正确触发端口顺延
    allow_reuse_address = (os.name != "nt")


# ── 独立窗口模式:页面每 3 秒发一次心跳,窗口关掉后服务器自动退出 ──
_PING = {"t": None}


def _watchdog():
    # 130 秒阈值:浏览器把后台页面的定时器节流到约 1 次/分钟时也不会误杀
    start = time.monotonic()
    prev = start
    while True:
        time.sleep(5)
        now = time.monotonic()
        slept = (now - prev) > 20  # 系统刚从睡眠中恢复
        prev = now
        lp = _PING["t"]
        if lp is None:
            if now - start > 300:  # 窗口一直没打开
                os._exit(0)
        elif slept:
            _PING["t"] = now  # 醒来后重新计时,给浏览器恢复心跳的机会
        elif now - lp > 130:
            os._exit(0)


def _find_app_browser():
    """找一个支持 --app 独立窗口模式的浏览器(Edge / Chrome)。"""
    cands = []
    if os.name == "nt":
        for env in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
            basep = os.environ.get(env)
            if basep:
                cands.append(os.path.join(basep, "Microsoft", "Edge",
                                          "Application", "msedge.exe"))
                cands.append(os.path.join(basep, "Google", "Chrome",
                                          "Application", "chrome.exe"))
    elif sys.platform == "darwin":
        cands = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                 "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"]
    else:
        cands = ["/usr/bin/google-chrome", "/usr/bin/microsoft-edge",
                 "/usr/bin/chromium-browser", "/usr/bin/chromium"]
    for c in cands:
        if os.path.isfile(c):
            return c
    return None


def _open_window(url, app_mode):
    if app_mode:
        browser = _find_app_browser()
        if browser:
            try:
                subprocess.Popen([browser, f"--app={url}", "--window-size=1080,800"],
                                 stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
                return
            except OSError:
                pass
    webbrowser.open(url)


def main():
    ap = argparse.ArgumentParser(description="代理测试台(本地网页版)")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT, help="监听端口")
    ap.add_argument("--no-browser", action="store_true", help="不自动打开浏览器")
    ap.add_argument("--app", action="store_true",
                    help="以独立窗口打开,关掉窗口即退出")
    ap.add_argument("--server", action="store_true",
                    help="团队版:需要登录,监听所有网卡(建议放在 HTTPS 反向代理后面)")
    ap.add_argument("--host", default=None, help="监听地址(团队版默认 0.0.0.0)")
    args = ap.parse_args()
    ip_quality.maxmind_auto_update(ip_quality.env_cfg)
    if args.server:
        TEAM["on"] = True
        if team.user_count() == 0:
            print("还没有账号,先运行:python3 team.py adduser 用户名 --admin")
            return 1
        httpd = LocalServer((args.host or "0.0.0.0", args.port), Handler)
        print(f"  代理测试台(团队版)已启动:http://{args.host or '0.0.0.0'}:{args.port}/")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        return 0

    httpd = None
    port = args.port
    for offset in range(20):
        try:
            httpd = LocalServer(("127.0.0.1", args.port + offset), Handler)
            port = args.port + offset
            break
        except OSError:
            continue
    if httpd is None:
        print(f"端口 {args.port}~{args.port + 19} 都被占用,请用 --port 换一个")
        return 1

    url = f"http://127.0.0.1:{port}/"
    print()
    print(f"  代理测试台已启动: {url}")
    print("  关闭本窗口(或按 Ctrl+C)即停止服务")
    print()
    if not args.no_browser:
        threading.Timer(0.4, _open_window, args=(url, args.app)).start()
    if args.app:
        threading.Thread(target=_watchdog, daemon=True).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")
    return 0


# ──────────────────────────── 页面 ────────────────────────────

HTML = r'''<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>代理测试台</title>
<link rel="icon" href="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxMDI0IDEwMjQiPjxkZWZzPjxsaW5lYXJHcmFkaWVudCBpZD0iYmciIHgxPSIwIiB5MT0iMCIgeDI9IjEiIHkyPSIxIj48c3RvcCBvZmZzZXQ9IjAiIHN0b3AtY29sb3I9IiNGRkZGRkYiLz48c3RvcCBvZmZzZXQ9Ii41NSIgc3RvcC1jb2xvcj0iI0YwRURGRiIvPjxzdG9wIG9mZnNldD0iMSIgc3RvcC1jb2xvcj0iI0NEQzVGRiIvPjwvbGluZWFyR3JhZGllbnQ+PGxpbmVhckdyYWRpZW50IGlkPSJjIiB4MT0iMCIgeTE9IjAiIHgyPSIxIiB5Mj0iMSI+PHN0b3Agb2Zmc2V0PSIwIiBzdG9wLWNvbG9yPSIjOTQ1QkZEIi8+PHN0b3Agb2Zmc2V0PSIxIiBzdG9wLWNvbG9yPSIjNDUyOEQwIi8+PC9saW5lYXJHcmFkaWVudD48L2RlZnM+PHJlY3QgeD0iMTAwIiB5PSIxMDAiIHdpZHRoPSI4MjQiIGhlaWdodD0iODI0IiByeD0iMTg2IiBmaWxsPSJ1cmwoI2JnKSIgc3Ryb2tlPSIjRENEM0ZGIiBzdHJva2Utd2lkdGg9IjQiLz48Y2lyY2xlIGN4PSI1MTIiIGN5PSI1MTIiIHI9IjMzMCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjOTQ1QkZEIiBzdHJva2Utd2lkdGg9IjEwIiBvcGFjaXR5PSIuMjIiLz48Y2lyY2xlIGN4PSI1MTIiIGN5PSI1MTIiIHI9IjI2OCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjOTQ1QkZEIiBzdHJva2Utd2lkdGg9IjE0IiBvcGFjaXR5PSIuNDIiLz48Y2lyY2xlIGN4PSI1MTIiIGN5PSI1MTIiIHI9IjIwMCIgZmlsbD0idXJsKCNjKSIvPjxwYXRoIGQ9Ik0zOTIgNTIwaDU2bDM2LTk2IDU2IDE5MiAzNi05Nmg1NiIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjZmZmIiBzdHJva2Utd2lkdGg9IjM0IiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiLz48Y2lyY2xlIGN4PSI3NDUiIGN5PSIzMDAiIHI9IjMwIiBmaWxsPSIjQzIxQkJBIi8+PC9zdmc+">
<style>
:root{
  --ink:#1C1C1C; --ink2:#565656; --ink3:#8F8C9C; --line:#ECE8F6; --bg:#FAF9FE; --card:#fff;
  --p1:#945BFD; --p2:#613EFB; --p3:#4528A4; --pl:#F5EEFF; --pl2:#ECE5FF; --mag:#C21BBA;
  --ok:#16A34A; --okbg:#EAF8EF; --warn:#D97706; --warnbg:#FEF4E6; --bad:#E5484D; --badbg:#FDEDEE;
  --fail:#6B6880; --failbg:#F1F0F5;
  --grad:linear-gradient(90deg,#945BFD,#613EFB);
  --mono:"SF Mono",ui-monospace,Menlo,Consolas,monospace;
}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{background:var(--bg);color:var(--ink);font:14px/1.6 "Hanken Grotesk",-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif;-webkit-font-smoothing:antialiased}
button{font:inherit;cursor:pointer}
input,textarea,select{font:inherit;color:var(--ink)}
[hidden]{display:none!important}
:focus-visible{outline:2px solid var(--p1);outline-offset:2px}

/* ── 顶部导航 ── */
.nav{position:sticky;top:0;z-index:20;background:rgba(255,255,255,.92);backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);border-bottom:1px solid var(--line)}
.nav-in{max-width:1320px;margin:0 auto;padding:0 40px;height:68px;display:flex;align-items:center;gap:36px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:18px;letter-spacing:.2px;white-space:nowrap}
.brand img{width:40px;height:40px;margin:-4px}
.brand small{font-weight:500;color:var(--ink3);font-size:12px;border:1px solid var(--line);border-radius:6px;padding:1px 7px;margin-left:2px}
.tabs{display:flex;gap:6px;align-self:stretch}
.tab{border:0;background:none;color:var(--ink2);font-size:15px;padding:0 16px;position:relative;display:flex;align-items:center;gap:8px;white-space:nowrap}
.tab:hover{color:var(--ink)}
.tab.on{color:var(--p2);font-weight:600}
.tab.on:after{content:"";position:absolute;left:14px;right:14px;bottom:-1px;height:3px;border-radius:3px;background:var(--grad)}
.tab .cnt{font-size:11px;background:var(--pl2);color:var(--p3);border-radius:10px;padding:0 7px;font-weight:600}
.nav-r{margin-left:auto;display:flex;align-items:center;gap:18px;font-size:14px;white-space:nowrap}
.nav-r button.nl{border:0;background:none;color:var(--ink2);padding:0}
.nav-r button.nl:hover{color:var(--p2)}
.user{display:flex;align-items:center;gap:8px;color:var(--ink)}
.avatar{width:30px;height:30px;border-radius:50%;background:var(--grad);color:#fff;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:13px}

/* ── 主体 ── */
main{max-width:1320px;margin:0 auto;padding:36px 40px 72px}
.hero h1{margin:0;font-size:30px;font-weight:700;line-height:1.3;color:var(--ink)}
.hero p{margin:8px 0 24px;color:var(--ink2);font-size:15px}

/* 输入区:两个页面共用 */
.input{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:24px 28px;display:grid;grid-template-columns:minmax(0,1.5fr) minmax(0,1fr) 220px;gap:24px;align-items:start;box-shadow:0 1px 2px rgba(25,18,40,.03)}
.fld label,.act .lbl{display:block;font-size:13px;color:var(--ink);margin:0 0 10px;font-weight:500;line-height:20px;white-space:nowrap}
.fld textarea{display:block;width:100%;height:104px;border:1px solid var(--line);background:#FCFBFF;border-radius:10px;padding:12px 14px;font:13px/1.65 var(--mono);color:var(--ink);resize:vertical}
.fld textarea:focus,.opt input:focus,.opt select:focus,.mform input:focus,.mform select:focus{outline:none;border-color:var(--p1);box-shadow:0 0 0 3px rgba(148,91,253,.15)}
.lbl-row{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:10px}
.lbl-row label{margin:0}
.act{display:flex;flex-direction:column;gap:12px}
.act .opt{height:20px;margin-bottom:-2px}
.btn{border:0;border-radius:10px;height:46px;padding:0 22px;font-weight:600;font-size:15px;white-space:nowrap;display:inline-flex;align-items:center;justify-content:center}
.act .btn{width:100%}
.btn:disabled{opacity:.5;cursor:default}
.btn.pri{background:var(--grad);color:#fff;box-shadow:0 6px 16px rgba(97,62,251,.24)}
.btn.pri:hover{filter:brightness(1.06)}
.btn.sec{background:var(--pl);color:var(--p3)}
.btn.sec:hover{background:var(--pl2)}
.btn.sm{height:34px;padding:0 16px;font-size:13px;border-radius:8px}
.opt{display:flex;gap:8px;align-items:center;font-size:13px;color:var(--ink2);white-space:nowrap}
.opt select,.opt input{height:34px;border:1px solid var(--line);border-radius:8px;background:#fff;padding:0 10px;font-size:13px}
.act .opt input{height:28px;width:64px}
.link{border:0;background:none;color:var(--p2);font-weight:500;font-size:13px;padding:0;white-space:nowrap}
.link:hover{text-decoration:underline}

/* 面板 / 表格 */
.panel{background:var(--card);border:1px solid var(--line);border-radius:16px;margin-top:24px;overflow:hidden}
.ph{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:18px 24px;border-bottom:1px solid var(--line)}
.ph h2{margin:0;font-size:17px;font-weight:600;color:var(--ink)}
.ph .meta{color:var(--ink2);font-size:13px;display:flex;gap:16px;align-items:center;white-space:nowrap}
table{width:100%;border-collapse:collapse}
th{font-size:12.5px;color:var(--ink3);font-weight:500;text-align:left;padding:12px 20px;background:#FCFBFF;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:16px 20px;border-bottom:1px solid var(--line);vertical-align:middle;color:var(--ink)}
tbody tr:last-child td{border-bottom:0}
.ct{table-layout:fixed}
.ct td div{white-space:normal;overflow-wrap:anywhere;line-height:1.55;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.ct td div.proto{display:flex;-webkit-line-clamp:unset}
.ct td.mono{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.mono{font-family:var(--mono);font-size:13px}
.sub{color:var(--ink3);font-size:12.5px}
.empty{padding:40px 20px;text-align:center;color:var(--ink3)}
.tag{white-space:nowrap;display:inline-flex;align-items:center;gap:5px;font-size:12px;font-weight:600;border-radius:999px;height:26px;padding:0 11px;line-height:1}
.t-ok{background:var(--okbg);color:var(--ok)} .t-warn{background:var(--warnbg);color:var(--warn)}
.t-no,.t-bad{background:var(--badbg);color:var(--bad)} .t-fail{background:var(--failbg);color:var(--fail)}
.t-p{background:var(--pl);color:var(--p3)} .t-bl{background:#FCEBFA;color:var(--mag)} .t-g{background:#F6F5FA;color:var(--ink2)} .t-pend{background:var(--pl);color:var(--p2)}
.proto{display:flex;gap:6px;flex-wrap:nowrap}
.proto span{white-space:nowrap;font-size:12px;border-radius:7px;height:26px;display:inline-flex;align-items:center;padding:0 8px;border:1px solid var(--line);color:var(--ink3);font-family:var(--mono)}
.proto .y{border-color:#CDEFD9;background:var(--okbg);color:var(--ok)}
.proto .n{border-color:#F8D3D5;background:var(--badbg);color:var(--bad)}
tr.pending td{color:var(--ink3)}
@keyframes pulse{50%{opacity:.35}}
.busy-dot{animation:pulse 1.1s ease-in-out infinite}
tr.dt td{background:#FCFBFF;padding:14px 24px 18px}
.dl{margin:0;padding:0;list-style:none;font-size:13px}
.dl li{display:flex;gap:16px;padding:4px 0;align-items:baseline}
/* ── 结果卡片(方案 B) ── */
.panel.plain{background:none;border:0;overflow:visible}
.panel.plain>.ph{padding:2px 2px 14px;border:0}
.pcards{display:flex;flex-direction:column;gap:14px}
.pempty{background:var(--card);border:1px dashed var(--line);border-radius:14px;padding:40px;text-align:center;color:var(--ink3)}
.pcard{background:var(--card);border:1px solid var(--line);border-radius:14px;box-shadow:0 1px 2px rgba(30,20,70,.03);overflow:hidden}
.pch{display:flex;align-items:center;gap:16px;padding:15px 22px}
.pid{font-family:var(--mono);font-size:14px;font-weight:600;min-width:140px;max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pch .proto span{height:22px;font-size:11px;padding:0 7px;border-radius:6px}
.pfacts{display:flex;gap:18px;flex:1;flex-wrap:nowrap;color:var(--ink2);font-size:13px;align-items:center;min-width:0;overflow:hidden}
.pfacts>span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;flex:0 1 auto}
.pfacts>span{flex-shrink:0}.pfacts>span.org{flex-shrink:1;max-width:360px}
.pfacts .k{color:var(--ink3);margin-right:6px}
.pfacts .mono{font-size:12.5px}
.pact{margin-left:auto}
.pmsg{border-top:1px solid var(--line);padding:14px 22px;color:var(--ink2);font-size:13px}
.pdetail{border-top:1px solid var(--line);padding:12px 22px;background:var(--bg)}
.ctag{display:inline-flex;align-items:center;gap:5px;height:22px;padding:0 8px;border-radius:6px;font-size:12px;font-weight:500;white-space:nowrap;line-height:1}
.ctag.ok{background:var(--okbg);color:var(--ok)}.ctag.warn{background:var(--warnbg);color:var(--warn)}
.ctag.bad{background:var(--badbg);color:var(--bad)}.ctag.grey,.ctag.fail{background:#F3F2F7;color:var(--ink2)}
.ctag.pend{background:var(--pl);color:var(--p2)}
.ctag.st{height:24px;padding:0 10px;border-radius:999px;font-weight:600}
.ctag.st::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
.ctags{display:inline-flex;flex-wrap:wrap;gap:4px;justify-content:flex-end}
.ctiles{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));border-top:1px solid var(--line)}
.ctile{padding:16px 22px 18px;border-right:1px solid var(--line);display:flex;flex-direction:column;min-width:0}
.ctile:last-child{border-right:0}
.ctile.hot{background:linear-gradient(180deg,#FFF6F6,#FFFBFB)}
.segbar{margin:0 20px 14px;padding:9px 16px;border-radius:12px;background:var(--pl);display:flex;flex-wrap:wrap;align-items:center;gap:6px 22px;font-size:13px;color:var(--ink)}
.segbar>span{display:inline-flex;align-items:center;gap:6px;white-space:nowrap}
.segbar .k{color:var(--ink3)}
.segbar .segname{color:var(--p3);font-weight:600}
.segbar .mono{font-family:var(--mono)}
.segbar .segv{font-weight:700}.segbar .segv.ok{color:var(--ok)}.segbar .segv.warn{color:var(--warn)}.segbar .segv.bad{color:var(--bad)}
.cth .clink{color:var(--ink3);text-decoration:none;transition:color .15s}.cth .clink:hover{color:var(--p3)}
.segbar .segt{margin-left:auto;color:var(--ink3);font-size:12px}
.egbar{margin:0 20px 16px}
.egbar .egv.ok{color:var(--ok)}.egbar .egv.warn{color:var(--warn)}.egbar .egv.bad{color:var(--bad)}.egbar .egv{font-weight:600;white-space:normal}
.segbar.isp{gap:6px 12px;align-items:center}.segbar.isp>span{line-height:20px}.segbar.isp .segname{margin-right:6px}
.isp .pill{display:inline-flex;align-items:center;gap:5px;border-radius:999px;padding:2px 10px;font-weight:600;font-size:12.5px;white-space:nowrap}
.isp .pill::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
.isp .pill.ok{background:var(--okbg);color:var(--ok)}.isp .pill.warn{background:var(--warnbg);color:var(--warn)}.isp .pill.bad{background:var(--badbg);color:var(--bad)}.isp .pill.grey{background:#F1EFF6;color:var(--ink3)}
.isp .ss{color:var(--ink3);font-size:12px}
.isp .ikv{color:var(--ink2);font-size:12.5px;display:inline-flex;align-items:center}.isp .ikv i{font-style:normal;color:var(--ink3);margin-right:5px}
.isp .sep{width:1px;height:14px;background:#DCD3F3;flex:none;margin:0 4px}
.egbar .egips{flex:1 1 100%;display:flex;flex-wrap:wrap;gap:4px 16px;white-space:normal;min-width:0}
.egbar .egip{display:inline-flex;gap:6px;align-items:baseline;font-size:12px;min-width:0;overflow-wrap:anywhere}.egbar .egip b{font-family:var(--mono);font-weight:500;color:var(--ink2)}.egbar .egip i{font-style:normal;color:var(--ink3)}
.cth{display:flex;justify-content:space-between;align-items:center;gap:8px;min-height:22px;margin-bottom:10px}
.cth b{font-size:12.5px;font-weight:600;color:var(--ink2)}
.cth .cmeta{font-size:12px;color:var(--ink3)}
.cth .link{font-size:12px}
.chero{display:flex;align-items:baseline;gap:6px;min-height:38px;flex-wrap:wrap}
.chero .v{font-size:30px;font-weight:700;letter-spacing:-.5px;line-height:1.15;font-variant-numeric:tabular-nums}
.chero .v.small{font-size:20px;letter-spacing:0}
.chero .u{font-size:13px;color:var(--ink3)}
.chero .ctag{align-self:center}
.ctile.cempty .chero .v{color:#C9C5D6}
.cmeter{position:relative;height:4px;border-radius:4px;background:#EEECF4;margin:10px 0 5px}
.cmeter b{position:absolute;left:0;top:0;bottom:0;border-radius:4px}
.cmeter i{position:absolute;top:-2px;width:1px;height:8px;background:#D3CFE0}
.cscale{display:flex;justify-content:space-between;font-size:10.5px;color:var(--ink3);opacity:.7}
.crows{display:flex;flex-direction:column;gap:6px;margin-top:12px;padding-top:11px;border-top:1px dashed var(--line)}
.cr{display:flex;justify-content:space-between;align-items:center;gap:10px;min-height:22px;font-size:13px}
.cr .n{color:var(--ink3);white-space:nowrap}
.cr>span:last-child{text-align:right;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.cr .ctags{white-space:normal}
.cr .x,.cr.x .n,.cr.x .loc{color:var(--bad)}
.crows.geo .n{color:var(--ink2)}
.crows.geo .cr.x .loc::after{content:"";display:inline-block;width:6px;height:6px;border-radius:50%;background:var(--bad);margin-left:6px;vertical-align:middle}
.crows.grid2{display:grid;grid-template-columns:1fr 1fr;gap:4px 14px}
.crows.grid2 .cr{font-size:12.5px;min-height:20px}
.stars{font-size:11px;letter-spacing:1.2px;color:#E9A23B}.stars em{font-style:normal;color:#DEDBE7}
.cline{margin-top:8px}.cline .ctags{justify-content:flex-start}
.cbtn{display:inline-flex;align-items:center;height:30px;padding:0 14px;border-radius:8px;background:var(--pl);color:var(--p2);font-weight:600;font-size:13px;font-family:inherit;border:0;cursor:pointer;align-self:flex-start;margin-top:8px}
.cbtn:hover{background:var(--pl2)}
.cnote{font-size:12px;color:var(--ink3);margin-top:8px;overflow:hidden;text-overflow:ellipsis;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical}
.chint{font-size:12px;color:var(--ink3);opacity:.8;margin-top:12px;padding-top:11px;border-top:1px dashed var(--line)}
.cfoot{font-size:12px;margin-top:10px;align-self:flex-start}
.cskel{height:10px;border-radius:6px;background:linear-gradient(90deg,#F1EFF7,#E8E5F2,#F1EFF7);margin:8px 0}
@media (max-width:900px){.pch{flex-wrap:wrap}.pfacts{flex-basis:100%;flex-wrap:wrap}}
@media (max-width:640px){.ctiles{grid-template-columns:1fr}.ctile{border-right:0;border-bottom:1px solid var(--line)}.pact{margin-left:0}}
.dl .k{color:var(--ink3);min-width:120px;font-family:var(--mono);overflow-wrap:anywhere}
.ok-t{color:var(--ok)} .fail-t{color:var(--bad)}

/* ── 网站解锁 ── */
.exit{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px 20px;margin-top:24px;display:flex;align-items:center;gap:24px;font-size:13.5px;color:var(--ink)}
#ul-exit{display:flex;align-items:center;gap:28px;flex-wrap:wrap;min-width:0;flex:1}
#ul-exit>span{display:inline-flex;align-items:center;gap:8px;white-space:nowrap}
.exit b{color:var(--ink);font-family:var(--mono);font-weight:600}
.exit .k{color:var(--ink3);font-size:12.5px}
.exit .err{color:var(--bad);white-space:normal!important}
.exit .opt{margin-left:auto;flex:none}
.exit select#ul-proxy{max-width:240px;font-family:var(--mono)}
.toolbar{display:flex;align-items:center;justify-content:space-between;gap:24px;margin:24px 0 16px}
.chips{display:flex;gap:8px;flex-wrap:wrap;align-items:center;min-width:0}
.chip{border:1px solid var(--line);background:#fff;border-radius:999px;height:34px;padding:0 16px;font-size:13px;color:var(--ink2);white-space:nowrap}
.chip:hover{border-color:#DCD3FF;color:var(--ink)}
.chip.on{background:var(--ink);color:#fff;border-color:var(--ink)}
.sum{display:flex;gap:8px;align-items:center;flex:none}
.sum button.tag{border:1px solid transparent;height:34px;padding:0 14px;font-size:13px;cursor:pointer}
.sum button.tag:hover{border-color:currentColor}
.sum button.tag:disabled{cursor:default;opacity:.55}
.sum button.tag:disabled:hover{border-color:transparent}
.sum .sep{width:1px;height:20px;background:var(--line);margin:0 6px}
.info-btn{border:0;background:none;color:var(--ink2);font-size:13px;display:inline-flex;align-items:center;gap:6px;padding:0 4px;white-space:nowrap;height:34px}
.info-btn:hover{color:var(--p2)}
.info-btn svg{width:16px;height:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:16px}
.card{background:var(--card);border:1px solid var(--line);border-left:3px solid #DDD9E8;border-radius:14px;padding:18px 20px 16px;height:196px;display:flex;flex-direction:column;position:relative;transition:box-shadow .15s,border-color .15s;scroll-margin-top:96px}
.card:hover{box-shadow:0 8px 24px rgba(69,40,164,.10)}
.card.s-ok{border-left-color:var(--ok)} .card.s-warn{border-left-color:var(--warn)}
.card.s-no{border-left-color:var(--bad)} .card.s-fail{border-left-color:#B9B6C6} .card.s-busy{border-left-color:var(--p1)}
@keyframes flash{0%,100%{box-shadow:0 0 0 0 rgba(148,91,253,0)}30%{box-shadow:0 0 0 4px rgba(148,91,253,.35)}}
.card.hl{animation:flash 1.6s ease-out 1}
.c-top{display:flex;align-items:center;gap:12px}
.fav{width:34px;height:34px;border-radius:9px;background:var(--pl);display:flex;align-items:center;justify-content:center;font-weight:700;color:var(--p3);font-size:14px;flex:none}
.c-ttl{min-width:0;flex:1}
.c-name{font-weight:600;font-size:15px;line-height:1.35;color:var(--ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.c-grp{font-size:12px;line-height:1.4;color:var(--ink3);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;display:flex;align-items:center;gap:6px}
.bl{flex:none;font-size:11px;font-weight:600;color:var(--mag);background:#FCEBFA;border-radius:5px;padding:0 6px;line-height:18px}
.redo{width:30px;height:30px;border-radius:8px;border:1px solid var(--line);background:#fff;color:var(--ink3);display:flex;align-items:center;justify-content:center;padding:0;flex:none}
.redo:hover{color:var(--p2);border-color:#DCD3FF}
.redo:disabled{opacity:.4;cursor:default}
.redo svg{width:14px;height:14px}
.s-busy .redo svg{animation:spin 1s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.c-mid{display:flex;gap:6px;margin-top:16px;align-items:center;flex-wrap:wrap;max-height:26px;overflow:hidden}
.c-why{margin-top:12px;font-size:13px;color:var(--ink2);line-height:1.6;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.c-foot{margin-top:auto;display:flex;justify-content:space-between;align-items:center;font-size:12px;color:var(--ink3);gap:8px;height:20px}

/* 详情抽屉 */
.drawer{position:fixed;top:68px;right:0;bottom:0;width:460px;max-width:100vw;background:#fff;border-left:1px solid var(--line);box-shadow:-12px 0 32px rgba(25,18,40,.08);padding:28px 28px 36px;overflow:auto;z-index:15}
.drawer h3{margin:0 0 4px;font-size:18px;display:flex;align-items:center;gap:10px}
.drawer .x{position:absolute;top:16px;right:16px;border:0;background:none;color:var(--ink3);font-size:20px;line-height:1}
.dsec{margin-top:18px}
.dsec h4{margin:0 0 8px;font-size:13px;color:var(--ink3);font-weight:500}
.kv{display:grid;grid-template-columns:96px 1fr;gap:8px 12px;font-size:13px;margin-top:16px}
.kv .k{color:var(--ink3)}
.dbox{background:#FCFBFF;border:1px solid var(--line);border-radius:12px;padding:14px 16px;font-size:13.5px;line-height:1.7;color:var(--ink);overflow-wrap:anywhere}
.dbox.adv{background:var(--pl);border-color:var(--pl2);color:var(--p3)}
.dbox.bln{background:#FCEBFA;border-color:#F6D3F2;color:#8A1384}
.dbox.tech{font-family:var(--mono);font-size:11.5px;color:var(--ink3)}
.step{display:flex;gap:10px;align-items:flex-start;padding:10px 0;border-bottom:1px dashed var(--line);font-size:13px}
.step:last-child{border-bottom:0}
.step .tag{flex:none}
.dact{display:flex;gap:10px;margin-top:22px}

/* 弹窗:历史 / 管理 / 改密码 / 说明 */
.modal{position:fixed;inset:0;background:rgba(25,18,40,.32);display:flex;align-items:flex-start;justify-content:center;z-index:50;padding:70px 16px}
.modal-box{background:#fff;border-radius:18px;width:min(780px,100%);max-height:82vh;overflow:auto;padding:24px 28px 28px;box-shadow:0 16px 48px rgba(25,18,40,.2)}
.modal-box h3{font-size:14px;margin:18px 0 6px}
.modal-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:18px;font-size:19px}
.hsec{margin-top:22px}
.hsec:first-child{margin-top:0}
.hsec h4{margin:0 0 10px;font-size:13px;font-weight:500;color:var(--ink3)}
.hlist{border:1px solid var(--line);border-radius:14px;overflow:hidden}
.hrow{display:grid;grid-template-columns:150px 1fr;gap:20px;padding:16px 20px;border-top:1px solid var(--line);align-items:start}
.hrow:first-child{border-top:0}
.hrow .tag{justify-self:start}
.hrow .d{font-size:13.5px;line-height:1.7;color:var(--ink)}
.hrow .a{margin-top:8px;font-size:13px;line-height:1.65;color:var(--p3);background:var(--pl);border-radius:8px;padding:8px 12px}
.hrow .a b{font-weight:600;margin-right:4px}
.mtable{width:100%;border-collapse:collapse;font-size:13px}
.mtable td,.mtable th{padding:9px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;background:none}
.mtable th{font-size:12px;color:var(--ink3);font-weight:600}
.mtable .adv{color:var(--p3)}
.mform{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}
.mform input,.mform select{border:1px solid var(--line);background:#FCFBFF;border-radius:8px;padding:8px 10px;font-size:13px;min-width:0}
.mform input{flex:1 1 140px}
.msg{font-size:12.5px;margin-top:6px;color:var(--ink2)}
.msg.err{color:var(--bad)} .msg.ok{color:var(--ok)}
.hist-item{cursor:pointer} .hist-item:hover td{background:#FCFBFF}

@media (max-width:1100px){
  .input{grid-template-columns:1fr}
  .nav-in,main{padding-left:20px;padding-right:20px}
  .nav-in{gap:18px}
  .brand small{display:none}
}
.kdlg{position:fixed;inset:0;background:rgba(25,18,40,.38);display:flex;align-items:center;justify-content:center;z-index:80;padding:16px}
.kdlg-box{background:#fff;border-radius:16px;width:min(560px,100%);padding:24px 26px;box-shadow:0 20px 50px rgba(25,18,40,.25)}
.kdlg-box h4{margin:0 0 6px;font-size:17px}
.kdlg-box .kok{color:#1a9b5a;margin-right:4px}
.kdlg-warn{background:#fff7e6;color:#a8650a;border-radius:8px;padding:9px 12px;font-size:13px;margin:12px 0}
.kdlg-key{display:flex;align-items:center;gap:10px;background:var(--pl);border:1px solid var(--pl2);border-radius:10px;padding:10px 12px;font-family:Menlo,Consolas,monospace;font-size:13px;word-break:break-all}
.kdlg-key span{flex:1;user-select:all}
.kdlg-sm{font-size:12px;color:var(--ink3);margin-top:8px;line-height:1.6}
.kdlg-msg{font-size:13px;color:var(--ink2);line-height:1.7;margin-top:10px}
.kdlg-foot{display:flex;justify-content:flex-end;gap:10px;margin-top:18px}
.btn.red{background:#e5484d;color:#fff}
.mtable tr.koff td{color:var(--ink3)}
.link.kdel{color:#e5484d;margin-left:14px}
/* ── Theme(字体 HK Grotesk,SIL OFL 1.1) ── */
@font-face{font-family:"HK Grotesk";src:url(data:font/woff2;base64,d09GMgABAAAAACTEAA8AAAAAWEwAACRnAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP0ZGVE0cGiYb1BgcgxAGYACCchEICrdQqVwLgVoAATYCJAODMAQgBZMHB4InG3dPk+nmeMHGAcTg/bSIYsom//XxxuJRVaJ2mmSIQLjgqcZzMIrwUhHN1hHVGXWpMIlLpF0mc9nGhSlprGkZZbof/H0rst5aXwL6d4TGPsnleXBZeymT7M6Wuzl69WAEWJAO40AhUQKJrhaM//6/6r6u9BSsp4Bli2ii+czG6Ekc2BR6fmam3KLvln/I29sqG0bdJZ5DSKlF9H/gt9lja2Oprt23yRQEPnyyxEIEBGGkYNXmdGFuVy7aZevdeV1eVHsVPzbnH+7Hv9bWLkfXcPAtbWxxRaUCYSUYyHgpD8GcX28mTdIFQO4BkT5FaFcdIGgShlD9fdqsT4BaAquuSKeMuNA3N9h/WzXt0LK3b14A/3/ZLD9Vrywyt83ZqVxjpJg5A4wAI033TEs9b/tmpdnbGjjtAarkPZCOQNKsVLAmGGNIEAKtZETK1pljRwQ/5Mhx+IFephrQshz1aiKhjTk/O3bDt392UN+voIwioYgECSIhSCgi2XZ3x357X+bKpJ6ccMKhbl9r3PonjQL8/bgvAfj9g06A/9/4dwQ4gpvWJIH8R1CggvLroa8St3SZv1Kpt0PWifZkBJCWpykGTAugLZmTx07UjkAauLSxFi2rUgzBr7DaGd6AVuFNJj3ebjLgnVZdvGTSuOBPxmAJCRlxpfcVN5WG80bH/KySCt1UVa5Z8kyvZblPFpYTtIAjc8dKPa2HKEYWAcGFCLTh1J4/4KZnj1wjjpc05BgU+O5/IwasEOZbnD4KADTWS68O6ZIeimvJfOEnLg1KTmUjViocbHBli7UrFt5h6X0mEVoUonNAEgCB8bVZ2di6euc9OT5RUM5QYxFChB2yo32JSauQRxt5Y/PhfrlZgs4A93t7xrhGOklZAk6kmuD0uLRUFj1VkI5mIiaMDY+VGkvNKisra8IZ3Hid2UIFrnYK4okojMDRFIFAJTDNYF6tQUZHR87BzjLfuM9aIKjsY6eMAq0VVtS3xUn7IlzaZZV+v615xbA97UpHAv1keyouXhlaSULHZwlmyOmhUAhAaMq4apHhFeExxkrARY2NBk+0WCi4NfHPcDDHQgfMOehBtrwjYueM5668Al4FKOUPdW6hsyTdUOC6JUFCGgQ8Ua3s/w2I2N5R4J4gKa06SV26bIM74ThcgUc85/1YEV7cZLyd+EzO2557czI/LtYWuQW9KLXTSEMVl3LaIHsl+TPhku8uoAyKV4GL2h0iDdleFRH+jGUlsQ4xTJCPIkhzQLgwEsNEobHPMYIqQlaAdI1c3yTMp8hhks0DS2lN1Ja0EwyBVxnHsDPdVWqPSVeykcsXjEVejWKrboN8m1+gnajH9nED7RXtqHNinfvgUuiu1GPUk+IaUUONBIjRFJWeGGmn6BX7tCHjVdwx6dxHF9JjBOW+RirgkkKJhGywLbKTDUA6mn8MOaE+v7RXpOU6FmRRkbI1lW0a2xbqWftcA/YKOypOgXMbXDQrPIY9ya7lSS498CCJgVSkwTa5tjF9YN/EgIbYJyOyb7ZRNXhMiTLnvhBj4SCSBJODNlBGqHlnxJUL+aIGtudyEkHI+coDYh0jToxzyIVyx3piRBkoHCToAayQlcgglRk661TICkU0Fwg/p+jMLUcYyAJGIi2QlB3PXcm/go7jRclI1tjY2untHXzkG98avHJ0cnZx59GTZ1dyvaXg8HRIGPsZgtnE6ujmw6Vqcph81llKD/L4IKu7Sf3l78cF0Kipa59Vmq2yvnVOQSanA0JSZnMy5dwaaEOVk28zL2sWtxmj20OzqO+xlR2thBhGcj+1CNn4JMf8NQkgQZyWA+02kUyiQHOhuTiyGISGA9PyBNWXqgM20xHPvIZSNzoZ3QeZ47fQf6qM0xAEqCxCFaBBOICGIGNIIzKrP89Az9sNMfSVUWGUB8EQcxfU9Awa2YUnbZ75QtcjqvcTYGglQ/p6G4c46j8KFj4Fg0Q4qTml3Jgm7eYkzg7POaCDYyiMCbfEn+yuEXMHvo9LlerbvtwGqEfvLBjRGwJCJkLgxqeCEtIvEAMjwXxx2LSJYRXSr66ui0O0fDkhWwFIhxf0RNwPgAG1RACdOJAe46YRda5mwoYxGGrEw33Obj4jy8/PIdF2sl5sMNmDV+7kFgQfLd9Oo4NZGT3N1YCtE9SOabtbq6DFRWP5HHClB3EBzqMElfs21pIt5utbl1HBTufi5M/WipsMsh+JES0OWYY2RxBr2TfdPwuHyOtju+zdFtgDmQPhHGLBmVYmfjYIHlnppmzWceaNY+rf5FBYRwatVUQQRSKfz+zcGKhW6XWvTzskBOK3nwubuxKL2JimhuqitJ7nyKAP/WlCGCTPfmyCmaUt0VhFEdrOkdRhJTLW41RwghcWEDhNXM14iuaZIg47l+dFs1CDG+Ip16V2e2ZpF424OF4vo2CLfBrzu2z8sEjG2mYSBQhoIqIRwK6ptodK3+hJ4GPaErhOKnFonw9kIzfmmT78LfvPl7lpB/vrrRXACdK4J7ek69OfZ7ret9cur3FM2+owZHryvF+Sql4ke3ztMYSksgLoFRAfSHzMCZtnj5DvcEMi7ebNVuhC28IOu07nvjm7XimAFbeZE6F/mJwppCukt94o8MQICBvYakst2bbQ5iHDLeQG7zU2rLFBeAYhOFilKcDpLLNmv7efxKlM0xtMRerrSq00bMl94jkmY3qWTRrmNsoih0lzg0x1+9xUBjIZllymJ+ss9VEbfB/W2eAJKPeHODhbdCZDoOcX9brbpfXr9L6WbpTroSXm/vnlAWRv56eVJUg8rnng25AnbLe/GDFVL+3c38FUy1D8UndPIViClC433x1EEFlgDIQANgAdIiEATGvszqMzTad+MvTq5fw5xaDptISYUSVkddfVS1qPLuOGbqo4mBMkAt2QGWtVnDHjeGEqd6zaf2u2CkF58pUewKq38r1oA26Bk98I/HO64bXo2BDLzCUXVkTlDLlTSP0vCmK4NvGOTCK2HHhjAZz5VkWLZVWbkYKXgNaJVf6FFShSgoBIhKTMCigI2klppBKAj5RZINt1aVDd3pxScNU5JDErrng9S9fnZmVKy8+RLgLqAZIBtlV+ewhJ9iHP+4Orda8PIAWQKs6nvrGezmop9rDVdIY8PHSyesDmJ17SZXi7ICi2IqFZeQgcS1FA6spw6UN4I+BIbFHC0eLl29jQfNG0NAIU4xALz/9r2g4xFumu0ryYML7wgexGZ+EbXhDAzEpFdQJB8FnOX9bU2oc440YxpYoY94AVNsp6ymjzCEzJ3RJIkavIGhglAnMuqJWT4jpXkJKwVrLGt6MIgzUSz4S4Ra7G9UVTxc1tanSxPE7SfyDOLl2AyrXKNHWVKgbiZncQOu9YhUidMGQ2d3J1rhBdW519eIEGyJ8cSJ9IM+9JFb0+4+u43pASjBpdN4ABDl0PNYmzeU/rat/4Q9MSMEBvoKzCN9Tn7OzMfJJUXDqLt7sjdam2NaUOYzZYmz3NERPIgiLTEtBIB5HNwvqcCJbshRBk4TJrBFhekqwhKsttCRhu3K23Wb3Pz2/WGNULkD1YmE1p9Myn1DUBzYON7bXHPmZlTtKdX0LOo3Gqsa6C9UZJKzpa3Xcw9bde2ht8kqv71NfzfKty0prmkU2QIE1Yji5EpeWGHzrwIQBTTygFAdtgFFq3we0RNzKUO60s4/bAqbtvDk6kZ1qTTNZc1tAWivaYgKQR/pVxDpPcQJTafiUC6uwMR8XJkL/SB1w27/SoNWuSiETukJf14Q5DpJ807KwkiIz3JEqt73ckCSZiWFKC2TOCaq7hhIpf5rEuq4L1fHJLEKojNFK2hbMxlOSLv0Y6gGfgvoueJV/DJ6pR+XCDOnjJgYNvxOh8LJq1FrwB9J2I/oX/3ERlamaFrX3lA/CIJ5Gf/Qbe+5vyrwcVeXyloH+9r7UBKyR6+kt1apu5cI2RGNAa8lF2qb1Sm0AqwrRCgACZch0+C8JamXJdXcSbN0lqeUgUDmxPndlTYExQpqu9jhA6bU9oVPdvTB6wARCMUmZrDE94uK64KzmGAY2x/FsNOIf8dTYn1hBCS8MIKSRu09A6GpqDegWOWxlRBoHyQyrYfhx5gKRzGNi80p/eDtwWZHf/7IbigQ9bQkCaS4BeqQ8++U2jNjnGI+DrF6rM8VCvj3GNJmQEgfghgIMKhC3rhtmyV8e3NyAKfnQSw/y72U4bAjOmU1WaCvUXRvwReAazgj1hcsLCE1aus0qC9qh7FCaYu+5bxJ0Qlrm3pq3ZGcxOIfW/MyXeqWPSegOE9IWZciPGM+C3CdUi+mbZijXmTRotLAcxJYr0pu4P4L2TJ1dy/0lBX/2DbA15Vm8ouGC/CAJihAc2QuH2ChuB/IEkg/wYrYbriVRDHej5DMjEDinTBhwa8Q/l8wfy07iyGt2UEqXdyvKIca+oT/Ek2WpZCCXLaUwvTGZTfQ3ugQ18MUJUXLDr+8XDyafVxChsJHVa/8xZ38xH4OnqZ3tTGdN3orzgnA0hW14Vk7i4eqkdyMoVU0ivd+Lk8KLXWmRaq/uh6Q1e4y27fGGl120aX5weTIYdxOqHPdOFHKAiidauVQO+/rNNES9/Y0XWleApmPfCbb3dfvjpVwhrXjlrb7T5HbJuJezx30AsnNjadEenkD/RO3ql+1s/iaWWfmuSJz9Q/4BiYBcevpFN261eO0v52yonGVufRzM2SnGpMju0MiqZqTxFuKaxx35fbb/EA+kLOstVej3nF8scefZMwg2caUmtYWegnULq/76KlKTQxpzRwu0s2AjMeGYG7gLqhPVQad4FT3hTQVMOAh90C3r8Ehn0ntCs9+PXhULBMislw6up+XrCONsxzs5q3FdDt36lUX9+iIuyJjyDK3e05E3KE75oApZdlqyPQQ44hPWDN00WsQhWsiI1kkBXuh3uTm7qaXjEfITOQu/yiTcywHEJXd9h1dl4qDlO6F5+EnGhsu8tA/VObneAtdbe2TQShnfiPWzM2dp01hvN0TFuoWbaWQFgw/mrFIehIEoAJWCogXGtyzYZzCCFDJ2ZP9hWSffQf1vAPQiIn3MaGGo+O5FLPrTM39HA+7YV6KgpNdzqJHIBmUJm/g+GOj5oufqrlX/n9cG9AD9eBBygAmeAs0IAnAdRgQBEmhOzBEXD5w/8qIH9vIH90OmPgHn5BYVFxSV4ApFEplBpdAaTxeZweXxBqVBUJpZIUZkcUyhVao1WpzcYTWaL1WZ3lDsrKquqa1y17joPhG06fgI2/ynb/zQQIf8nkhYI8Bt8ht0NhwvAJaACqHHPCxoR1fKMJCaSAcouyLnEwJeesF5RF9ACGPflIrDq/UVyIIXeBqhxQZKZh+RQacudZfha5E7U98DiwBEFegdmxHH/JybvfVYIip2CoZ4uJNPA1+huwa9Qmp8DnRv6p1RdrSKHKCgF31P0DV25fw71oNEfyJ27KpxSkeUBmUNdA9hd+p4T5R+7IA1RQ+aDJ/SRe3/YzefrQ1L3iRTsVbFPkTIVUTYiHFaRwfxq4YUMwrlYnQsoTAY3p7elzHJVWIGJhG7E4+x4GE1cMXZdnoEMcW1DgmwXrDikTDvvRtmJg+WGizg/4rzA6PMyiZyDzbRNU5SI2WzZAt0lwdN1fJl//rKM0armGSuZmWvtu6Y+t+tcT8/DaOyemeIYlqgkBhhaTBfOo6Q2d8vWOS5ubjE3bbYZ2iChFtOp2gY9Cwlr2xQINJPDJirAMqZv4voMW2xnh9d0dacdRvZH16CVfSpiiXyEU6GhgIxfvEvRfYC6CijP+G5fbeEyUEWHITjEcFfIhqyH42lRxjzOVsS8QlJvQ19tUSo2vaqbCsiql7ciNslbbnL4w/cyBMHp0hTIpyL5Z7QOt/7+KjnnHYMIq2Lrqu9J7UemnCVhMt+uarJE0pLOFPuJsBc0STY5XJabNzE9Axmenq/SmJSVOTnHwOiLDx9c1QFUZebj24fgHzQBlNiJ9neyJ3bJjg3b39+VpPTgocbKvTPvAJe1y2Vn/VRXd6aylYdXzUVcQLqsGkqEfQZRfCDCmyaSjtdAGXai/Q12tDXyOo21rlgH6WXHY58CMmSfUJB0kdDEw8GMLJDuSppaUESWSJQF5NIN5umNRRkVwXI7U0QF2rXzWGWyFaijhpVMqSzFKSlaYcIu+H8HAmN/eA2sn5ouDtMkQTTELCjxebX0LKqW6WzWF2s8mXhniuw8Wom3TdUPaEcgHnxXcPn8+9vc2/c/X75GAnZscOncu1OcW/c+XbqKuYqPsDOQOVkUWbDmnP2UdZxPhZzCqVlLm92eZEpNZjPCSSaHkygSVsTc5P3JFuogX4FOWCSjFmAgiSGjkRuWIoeE7TdMjmk0VCBNZ43SAwQybLjxgXl7bYu8JMebjmTPuQu3f8sIMM2S4oYv6Tod9QzP8WhrLjfT8MFrXTdfttpUJ43Eq25CUPf0J0YfGZ1pJi90c5U9eJwhxWKLT0Tf5twpp3u9AAYSDOtT/Br4DSyoyd5GYWx+XEF2o7FQvZTrzLtr6qBQSku+Nf75968To9SdE0IWWUFqHBajNkgLIFtk4XbzenvW8FPsoI8l6yvzUJPVJO8xNDt7WnZGD73JIoPbihWpN5XiwqICIxXDiXbDNR+DFWldvNMEI8TsDPFqjmo1H9bo7Q9EYQWVIS4I2gOj1x+KO7Nu+OdEIkYntIZ//KnozMwaejMaMbQnGHbk1l6cVBq2oQRaxYPoTZpoo0jszdBZM1jVSFc5LRyanwfZ3WgiLxI5sTNzfhSeucLvCzOQDaw18A7AesQMWoD9GrLzRGCtx/cpSdSTMefSSJg8C/WfMcu+f/nyfbKfdk3mp0szhfkCeallUed8r7orYAU+RMV9y86yVCBtb7wzsf866HAvQg4lWTbH8XGnMtCuQ/vwcTIWbY9FbdsWb+3wtm5fuOWbZd66YNtX2zr8m2PriFpjtvmrlYkIyVlFwgaCsVG2tIuXV9b+aH9GPNzUlsSOKVRlQNgLt/ctqecOrQNyewcgSxMgZiYobqzgGDLcL+eanMRA2jXpL2/AZD2s6FTF0AmVJ62tdRMpJkjHziA/JPBAQ3PpkJyctjDyxT6hQ2CduXiL9EsUsNyhHeh//J2903qNZ7sY5Ktk6Hl/0dyyRXMLH4uqohD46iv+V4GveF/BAGm2kzZQ8mA/Y4T4GIf4xGXCExzSE920HSUPDtLGSbMc8uwV4ix33uXRD16GnLcskbBjSeRKzLK4yZdhka1YqnTrVQqHVsDUyIIlQaLGLFK73OrFIVEwls4/nqQ73DyVlEHRlAWLgiSNA564V4LVSKRyV5lAU6HAVE7f4I4p+o6p+ddHvsegv4gnEFEqhYSO3ifBXH3yGkazortIYNIoUmcSpDXx3QZtzS8PRpz2XndzpbFkvdQr8x28gjfmK4MVOpW3Wi61Wg2EQ7fwioXuz5a0lZYrjqc7n74uuMhbqShQSWjUGQYLFWKbw0rNpefURQYtj20qhcD37/Dfgdu5Osnb9Y3CJ3iyss6JTz7uuAeW5baPP2kTZcPYoq2xXnCtOjhxpMFW3bIySxqhL0/KP7EyVsd6V2etbuAnYePcjz7iTf//A90jgY267RvB0o+ZxtR6iSwKC77tLR+W5NiGYXP9/snAG0a/H78/4C+Z8NbrxXuKSu4mv7jJme6WiNNrc50/AOVlyTSadYXTKmTDaFmX+CPx63ZB0oVZmRGOTK3HDMY6nHku2Lw96EpEXB9Ddh3ZkfT/rPFarUaPUbH7FRz/YiffKBejJlXG3J6WYJWzzWcu0+k+MGS6HdraXXG49mmjuPE0etpN8nwu1s6mpQD/jadnu6d+11igamt8ufOv9CVVVszgDunUFW6dl2+TrRQHAmI64StUCpo3TBnRbrt7945Hdg+6xeKXXdqjS56cNT7s8yoVjq7fLYC8/DPBPqYzd5yAjvqhB8IemcI9O8kwsk3NtUZrwmtiMg0nHlW4ZZ4vCAK1nM9RywQ8nZgjVGGZ5eNuvRJzWbT6GgumhKmHHhkadEv0L9Vqjy2d+t+UGe22ub9epPJ6hrGfSun17s6F9nNRVVS5TMH++X05uTCwUde/Edb1+SL7i5yh/V/v/wr6xnn9vG0PwWCo7NPZjU3+P+v8Mgc+etdK4JWJmMViI6pS6jRoaWUsWF2bqnMyCuVMkWK9peyRqDIK8y6++s83g3/hXr039+e0mTIYqtay2rI20VTxqNbktSg5u1N+HR8T9K+0m2uLTq4bIC51a50VdzWceP2dC5ff++TipfeePan8LE+3bvd/4loHsUnYuUVSayemhN2A5NTceVPry65RxNfs3+L6WhB95dX6LZU2Hss83rd5jytZH57ccZSPSXmdw3tER40WhVxpFpfehI564pnHZJMPH3xNfd8XvDtOd/fu29nfcbz7tOju300PQvSV+y/cvnV+cvra+VZxcvSe4dG9Ix/e9t3gKfHAHy6Ja+HAks5Mb4jv/MMr8WIyFz758IFoV9++wYHr9PaGtqw6x/uugTd/tLeqz6hrIufGuNg0hsWwyaMzDfPq9JbmRS500YKVFrvCrPL4ejaK3Q+2R3bCfuPnQzemZuWQs2freOXv/66utUMigUNTvmms7tMi2Wd438Y43i/osPJlPlhbpVD63jTVClhd05977p4JL8cpJ+65NfTz1smeXni0fu6b7O2B6CuPNTb5Xe5Wf2wrI9F5ZmDwTCecIHp9ZmnywOSzE/teCS7cyn0HzW5vnUVQcbEp/lQyVqbr7eud/OOMxaa9J0Cx+Rr3w7x6rlzeuL6au8fyX2d7vshOvLlyDfqXVfZ5SPmuWK/dHc0kbzJfe7klz5Tw2gfF8STVUcdTSxk5Ra3Efzm179NfdhdW9MZgxU1zYqJ4rgnK6/aegZ4Z+a2nb7qdAf91bGpr7w5gvqxbPcVbPaX71ATffzylOm2/ThPdoJ22qzqvFcU1/HU8FPyR9l2F5RnCcwTz9xVzbstLlBcpUNgh7dLWt8Pvhc1pFzvA5pc5z2DPSArZzytviSG4iDVF6X+znwqd365JzYizBZmTu+8myhQL+D99/OMnPyoPNR5sBMt01ggL9pM7hpQNQ4D760CD180SLfBxw50at1lpQfOrqndmy+QKSY3Q8rmu3vGo1KHOZfVZeEoa6SpoauERsT+KTqMCu1siqk0MJROx0ZhIZwldOfvp9NXRM28AyKjzWsYjcmpjQKvC/NgG9M3lKg5Nb2y024xxPV3Jef9WjrReCYvrjNbxWGPHcK3ILbEL0Gk06neLW0UTsv4O6HXV4Quwso40j7yb3NsQCu9wrcsL46x2l5Yi2/CzZ7Iu2zB58coJersKs9RBxyshdkg9vLOEaYmuNTjU4+zxaWi8ZyNqSKtZYchSkbCE3NOQMmiWbtopwzbKBfaLMu0Wt1nNl5WuQ3lnOLpQtUk07RnN5smlbBYq4fNMmMV5fuhuqaEEn3ORjtelN8tlC5ZM3kMH5ysoiRBIWco9dSy0YKJt+LXPwb7Dj/lR23fod+C4e30LPxm7YXjBmZ40oQG18BeLPYev/bUkfPX2C2zDpfRU+164vNiVsKCGUnrWxAIDOH+W1BT6tjRtaiO0NduMMRcBXTOZ7H7mJzT3UGMpb3lRN/7CaOjZXFOHto69v3U0FOwfjcf6x28JDldHL1VHDleFK5xQ/tk0Gg24y4R1sdFEMjFUK6yT2gTH/9VZtlRW5WY6Q1XU6aiOwZVnXdoi7L0xOuIRusWOKDr98b/OjDmcbhyDzhyqrtQQEH+fGrIdfDpR/uehPJHJYlsBX9eqqBqv+lrLjVzFF52xrbJln2NIa1WaNk6ARDDYaG2yU7ZV9nWX2SqvAXLnL+jOZ91fprKyrcNS+kwru1WmLlsHc3a7I+imoJsOtw29/RH6HVpX0gBvf/Kt+uC+w/tUT30LZ8e+VYZ3b98t7N8V2aUY/VY8sHdwL+Q8/9uNX81jT1LCzP/J3vzNPP706NMw9qz55Zc/V1/Yd/c+dcaU6W/ZWJ+MP0HXD4h48NJKBltWejn3u6cZb75UONMRZpMQlXnG8NrCt5ZdLl6PFFFg2z8/M3+GopWUImR98WX0rYWvbZoxqxASO9wxU/jSm4ynv8u9XMqWMWD37U1n7kwtyR6cRWPJxCZ2oXKkfG2ugcFUShxAm0ZXcL6/pbFjd2+5Eq5I8w/7PL49VWkBUaAlk3Htl2Exh+7dACu/CwZYKf4z6BG9hZHBu8k8m+Xl2/NFFdFUpbpBn4WxflvPY6MmC8Yrn+U/kf2QuRMP+8sLcBue3ADsePhxeASzK/koeUXByoePPjzH3lvI3Mss2MvKvwPkl13nXPflce78usv6VtgkbGb0nZxrvmv47olD4AqVCe3oOTyS0y6jiIh8opAiW9t4bLCrTS3gvvRAhy/Hrsow8ZBNeHOGOqumPeQJQLzMnb7A3uIJbWPIv5Tlyq4/HknWLrD5U00Faal7lu5vthS2QnjOhFboKfANCA+1KgTWPCgc6JgeoXY2WMOZkOAU25PHTJ/vGshKr4HnIf2tq+hkevKKVy3l1VEdSXF8yLKlVsF8920ambb9JptvVymxGkWGFF292rqtpsLTGTSynwXT7Xwin9P32S/lt9Lc73DxQBW3yl8lrFI/tKU3ONXtiXT7j3KPHmjsPt0vdSgs3Y9yhunDfg+lat885F4u+jvI4l9DVdzE/0WovSjwQFMKgserTY1OgjA4ATin12YrfsEExCaASBDTNMcJDXkbN2sBy+/J8yY0FsGZyCKPLEjM0GYjiKKMPi6xBl1rXLAwZ5ElV1dGRJSPViMKoqM8xLh2WpTqCDWIsgmYOWArl7W3bQFMbWTCxuwBJJMQzedJ8hngCYNC/NeR74VIbMqIFeW9GM2ES4qo75Gl5R/EiUWKDB6B9yMTJethU17hzkM2F88ryl0Kcsi67AViyCAUD1gYyyAv+QTJYPUzkFwO41ILzphDSyvQMh2mhhNWxj/wief0PYcf2oraizPSYUchB2eWcCYdRXS81AAjdqyX+bSCwCD7o66Lb6zIt62Lb+XEL5bHjzYHHS34+nF0xRmEYEpYMwH2vK41nyXIV+jzImuRpTJfY8tnmPMYGxxaZBaCRAgsBYCBUQ44wGI9SSm0952Uar/wQhOgSw3dIyWVpse3UqVbynkTAu1SOz3zptTe9iIhddCt+ELqaHCDJ3WKidW1m+6sfzPHfNEIATeDpBR6mpFSZz9Ihbl+kxpGhkEqnYxBqTI8N6NmwCG1MzaHpPaenfeM1MHw4lGpo4XFn1KnjCwof+47m1l/SC4uoV1SSIOgJoizgGCiY+BDeLVDoCICkvzqxSEMPAF8Y272M3vUC4mgsnsjELWQyuB+jvzQoshDBYPUpM4iP+YwhUYiIEH8u2aA+ZNvReQvkJTF/VP/cPENAaylg1BJimu6xB0Og7UbEFUy3uRPhQG282vQLAJYwDf3mRpgOioGOkWFUAbbTCiz1KIuRUnO9MkMOl34rFlaqNZdSqfIdoVUD5FTCFFHJrAbmwtPCYmLQSYQnICvkLcExBB0FiTIj/II8zPyAE+38SvhHLS4OIgEAoYmVMwYHIw3+TqZFoRBpceUQDjgUCwOCfjb/FuXMofK5XAEXLCLOxaOR0yzaAwCI/XzNxCvI8130LFY2B+LCX3qyONU8LMewU96BjJ34fkQlmeHgwxppsuqnkeTkBjlaTXn7xEVlSiwpRpco7QKKniGKAKE9DbeR/jyEoWUoFGyuxMIeQjeE40m7qakDcNekaGpbAIC9ZXDNSaklKKhCXKAqkEN/BJnCCIv33ZZQeu5i8rLrwT5ODWc0a8JrY41MLAX+43KTsznjwh2yBLuqEKWlURaF+lNF+Vre24guiAu4uLQV2RprhPSJAhh7bUchLIloiYwKj4afqT67FRp2tspKCQlym0NCkCrsUSFwuREhEzhMVSq480e6gEAAgn8CqbX0EOYJNiLlNfqlSByyZ7FzxBUcK5VM0Dgc6EIgSFo88gQWhWDBxpjtjwiHOJL0YJq1sMrorAAT/DAdVCW5Jk1KZXmUifFRxme8DyFIuUgHofP2oDGREkPWhEg8+6EjBDFonTx0hNDupD2NFRMIKcNvsiiqJPo8jSGX0GgOtS0tFh1tJj9BRQs2mZBHDrbptH/IAuFQ/0xBqwz9jGAKlEVp7Liv8cb6n8HUtoTq//AjPivOhvtQZSohaWbStNMVX+EcCIlpNHzTgOTUg84d1uqkU672/ZFgfNvASHfBOltaveWzLV2OX22HGviF3k3yY2fwgvDJ61YCTwCIhIyCioaOgYmFjYOLh4+gVJCImXEJKRQMnIYBSUVNQ0tHT0DIxMzCysbO4dyThUqValWwxWd5XZthwGYgbtx81BECX3ox4D0gbEzLW6OhZh0GeN2gBVgB/gaBg==) format("woff2");font-weight:400;font-display:swap}
@font-face{font-family:"HK Grotesk";src:url(data:font/woff2;base64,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) format("woff2");font-weight:500;font-display:swap}
@font-face{font-family:"HK Grotesk";src:url(data:font/woff2;base64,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) format("woff2");font-weight:600 700;font-display:swap}
:root{
  --ink:#000; --ink2:#3F3F46; --ink3:#78757E; --line:#E4E4E7; --bg:#fff; --card:#fff;
  --p1:#6B41DE; --p2:#5130B0; --p3:#1D1A3F; --pl:#EEEAFB; --pl2:#E4DEF8;
  --ok:#15803D; --okbg:#ECF7F0;
  --grad:#000;
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
}
body{background:#fff;font:14px/1.6 "HK Grotesk",-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif;letter-spacing:-.08px;color:#000}
/* 顶部 */
.nav{background:rgba(255,255,255,.85);border-bottom:1px solid #EFEFF1}
.brand{font-weight:600;letter-spacing:-.3px}
.tab{color:#000;font-weight:500;font-size:15.5px}
.tab:hover{color:var(--p1)}
.tab.on{color:#000;font-weight:600}
.tab.on:after{background:#000;height:2px;left:16px;right:16px}
.nav-r button.nl{color:#000;font-weight:500}
.nav-r button.lang{border-color:#DCDCE0;border-radius:6px}
.avatar{background:#1D1A3F}
/* 标题:去掉下面的小字 */
.hero h1{font-size:40px;font-weight:600;letter-spacing:-1px;line-height:46px;color:#000}
.hero p{display:none}
.hero{margin-bottom:22px}
/* 输入区:官网 demo 面板的样子(淡紫外框 + 白色内卡) */
.input{background:#fff;border:0;border-radius:12px;box-shadow:0 0 0 1px rgba(107,65,222,.1),0 2px 6px -2px rgba(40,25,100,.1),0 0 0 8px #EEEAFB,0 0 0 9px rgba(107,65,222,.12),0 40px 64px -40px rgba(60,35,140,.45);margin:8px}
.fld label,.act .lbl{color:#78757E;font-weight:500}
.fld textarea{background:#fff;border:1px solid #E4E4E7;border-radius:10px}
.fld textarea:focus{border-color:#6B41DE;box-shadow:0 0 0 3px rgba(107,65,222,.12)}
.btn{border-radius:6px;font-weight:500;letter-spacing:-.08px}
.btn.pri{background:#000;color:#fff;box-shadow:none}
.btn.pri:hover{background:#26262B;filter:none}
.btn.sec{background:#EEEAFB;color:#5130B0;box-shadow:inset 0 0 0 1px rgba(107,65,222,.18);border-radius:10px}
.btn.sec:hover{background:#E4DEF8}
.link{color:#5130B0}
/* 结果卡片:官网卡片的阴影 */
.panel.plain>.ph h2{font-size:22px;font-weight:600;letter-spacing:-.4px}
.pcard{border:0;border-radius:12px;box-shadow:0 1px 1px rgba(38,38,43,.08),0 4px 12px -6px rgba(38,38,43,.12),0 0 0 1px rgba(38,38,43,.06)}
.ctiles{border-top-color:#EFEFF1}.ctile{border-right-color:#EFEFF1}
.segbar{background:#F5F3FD}
.segbar .segname{color:#1D1A3F}

/* 管理弹窗 / 密钥弹窗:官网 demo 面板样式(淡紫外框 + 白色内卡) */
.modal,.kdlg{background:rgba(29,26,63,.28);backdrop-filter:blur(3px);-webkit-backdrop-filter:blur(3px)}
.modal-box,.kdlg-box{border-radius:12px;box-shadow:0 0 0 1px rgba(107,65,222,.1),0 2px 6px -2px rgba(40,25,100,.1),0 0 0 8px #EEEAFB,0 0 0 9px rgba(107,65,222,.12),0 40px 64px -30px rgba(60,35,140,.5)}
.modal-box{margin-top:8px}
.modal-head{font-size:22px;font-weight:600;letter-spacing:-.4px}
.modal-head b{font-weight:600}
.modal-box h3{font-size:15px;font-weight:600;color:#000;margin:24px 0 6px;letter-spacing:-.2px}
.kdlg-box h4{font-size:18px;font-weight:600;letter-spacing:-.3px}
.mtable th{color:#78757E;font-weight:500}
.mtable td,.mtable th{border-bottom-color:#EFEFF1}
.mform input,.mform select{border:1px solid #E4E4E7;background:#fff;border-radius:10px;padding:8px 12px;color:#000}
.mform input:focus,.mform select:focus{border-color:#6B41DE;box-shadow:0 0 0 3px rgba(107,65,222,.12)}
.btn.red{border-radius:6px;background:#E5484D}
.kdlg-key{background:#F5F3FD;border-color:#E4DEF8;font-family:var(--mono)}
.kdlg-warn{background:#FEF4E6;color:#B45309}
/* 网站解锁页 / 抽屉 / 其他:统一成官网卡片样式 */
.scope,.exit{border:0;box-shadow:0 1px 1px rgba(38,38,43,.08),0 4px 12px -6px rgba(38,38,43,.12),0 0 0 1px rgba(38,38,43,.06)}
.scope .stl{font-weight:600;color:#000}
.sseg{background:#F4F4F5}
.sseg button.on{color:#000}
.scope input.ssearch{border-color:#E4E4E7;background:#fff}
.scope input.ssearch:focus,.ipt:hover{border-color:#6B41DE}
.spill{border-color:#E4E4E7}
.spill:hover{border-color:#C9C9CF;color:#000}
.spill.on{border-color:#000;background:#000;color:#fff}
.ipt{border-color:#E4E4E7}
.ipt.on{border-color:#000;box-shadow:0 0 0 1px #000;background:#fff}
.ipt .bar,.pbar .prog{background:#F0EEF8}
.ipt .bar i,.pbar .prog i{background:#6B41DE}
.chip{border-color:#E4E4E7;color:#3F3F46}
.chip:hover{border-color:#C9C9CF;color:#000}
.chip.on{background:#000;border-color:#000}
.card{border-top-color:transparent;border-right-color:transparent;border-bottom-color:transparent;border-radius:12px;box-shadow:0 1px 1px rgba(38,38,43,.08),0 4px 12px -6px rgba(38,38,43,.12),0 0 0 1px rgba(38,38,43,.06)}
.card:hover{box-shadow:0 1px 1px rgba(38,38,43,.08),0 12px 24px -10px rgba(38,38,43,.18),0 0 0 1px rgba(38,38,43,.08)}
.card.s-busy{border-left-color:#6B41DE}
.fav{background:#F4F2FC;color:#1D1A3F;font-weight:600}
.c-name{color:#000}
.redo{border-color:#E4E4E7}
.redo:hover{color:#000;border-color:#C9C9CF}
.info-btn:hover{color:#000}
.drawer{border-left-color:#EFEFF1}
.drawer h3{font-weight:600;letter-spacing:-.3px}
.pempty{border-color:#E4E4E7}
.ptab th{color:#78757E}
.ptab td,.ptab th{border-bottom-color:#EFEFF1}
:focus-visible{outline-color:#6B41DE}


/* ── 库存选段 ── */
.umode{display:inline-flex;background:#F4F4F5;border-radius:10px;padding:3px;margin:-6px 0 22px}
.umode button{border:0;background:none;font:inherit;font-weight:500;font-size:14px;color:#3F3F46;padding:6px 16px;border-radius:8px;cursor:pointer}
.umode button.on{background:#fff;color:#000;box-shadow:0 1px 2px rgba(0,0,0,.08),0 0 0 1px rgba(0,0,0,.04)}
.umode em{font-style:normal;font-size:10.5px;background:#6B41DE;color:#fff;border-radius:999px;padding:0 6px;margin-left:6px;vertical-align:2px}
.input.inv-in{grid-template-columns:minmax(0,1.25fr) minmax(0,1fr) auto;align-items:end;row-gap:12px}
.inv-go .btn{height:44px;padding:0 26px;min-width:120px}
.inv-hint{grid-column:1/-1;display:flex;gap:18px;align-items:center;font-size:12.5px;color:#78757E}
.inv-hint .chk{display:inline-flex;align-items:center;gap:6px;color:#3F3F46;cursor:pointer}
.inv-hint .chk input{accent-color:#000;width:15px;height:15px;margin:0}
.inv-sel,.combo-btn{width:100%;height:44px;border:1px solid #E4E4E7;border-radius:10px;background:#fff;font:inherit;font-size:14px;color:#000;padding:0 13px}
.combo{position:relative}
.combo-btn{display:flex;align-items:center;gap:8px;text-align:left;cursor:pointer}
.combo-btn .cnt,.combo-opt .cnt{color:#78757E;font-size:12.5px}
.combo-btn::after{content:"▾";margin-left:auto;color:#78757E;font-size:11px}
.combo-btn.open{border-color:#6B41DE;box-shadow:0 0 0 3px rgba(107,65,222,.12)}
.combo-dd{position:absolute;top:50px;left:0;width:min(440px,100%);background:#fff;border-radius:12px;z-index:30;padding:8px;box-shadow:0 0 0 1px rgba(38,38,43,.08),0 18px 40px -12px rgba(38,38,43,.28)}
.combo-dd input{width:100%;height:36px;border:1px solid #E4E4E7;border-radius:8px;padding:0 11px;font:inherit;margin-bottom:6px;box-sizing:border-box}
.combo-dd input:focus{outline:none;border-color:#6B41DE}
.combo-list{max-height:340px;overflow:auto}
.combo-opt{display:flex;justify-content:space-between;gap:12px;padding:6px 10px;border-radius:7px;font-size:13.5px;cursor:pointer;white-space:nowrap}
.combo-opt:hover,.combo-opt.on{background:#F5F3FD}
.combo-opt.sub{padding-left:30px;color:#3F3F46}
.combo-opt.all{font-weight:600}
.combo-g{font-size:11.5px;color:#78757E;padding:8px 10px 2px}
.combo-empty{padding:12px 10px;color:#78757E;font-size:13px}
.inv-tools{display:inline-flex;gap:8px;align-items:center;flex-wrap:wrap}
.inv-tools .ctag{height:26px;padding:0 11px;border-radius:999px;font-size:13px}
.inv-box{border-radius:12px;background:#fff;overflow:hidden;box-shadow:0 1px 1px rgba(38,38,43,.08),0 4px 12px -6px rgba(38,38,43,.12),0 0 0 1px rgba(38,38,43,.06)}
.inv-prog{height:3px;background:#F0EEF8}.inv-prog i{display:block;height:100%;background:#6B41DE;transition:width .3s}
.inv-meta{display:flex;flex-wrap:wrap;gap:6px 22px;padding:12px 20px;font-size:13px;color:#3F3F46;border-bottom:1px solid #EFEFF1}
.inv-meta .k{color:#78757E;margin-right:6px}
.inv-meta .r{margin-left:auto}
.inv-tab{width:100%;border-collapse:collapse;font-size:13.5px}
.inv-tab th{text-align:left;color:#78757E;font-weight:500;font-size:12.5px;padding:10px 16px;border-bottom:1px solid #EFEFF1;white-space:nowrap}
.inv-tab td{padding:11px 16px;border-bottom:1px solid #F4F4F5;vertical-align:middle}
.inv-tab tr:last-child td{border-bottom:0}
.inv-tab td .sub{display:block;font-size:12px;color:#78757E;margin-top:3px;white-space:normal;max-width:320px}
.inv-tab tr.dim td{color:#A1A1AA}
.inv-tab tr.grp td{background:#FAFAFB;font-weight:600;font-size:13px;padding:9px 16px;cursor:pointer}
.inv-tab tr.grp .gs{font-weight:400;color:#78757E;margin-left:10px}
.inv-tab tr.grp .gt{float:right;color:#5130B0;font-weight:500}
.inv-tab .acts{display:flex;gap:14px;justify-content:flex-end;white-space:nowrap}
.inv-tab .warnc{font-size:12px;color:var(--warn)}
.inv-empty{padding:40px 20px;text-align:center;color:#78757E}
</style>
</head>
<body>
<nav class="nav"><div class="nav-in">
  <div class="brand"><img src="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxMDI0IDEwMjQiPjxkZWZzPjxsaW5lYXJHcmFkaWVudCBpZD0iYmciIHgxPSIwIiB5MT0iMCIgeDI9IjEiIHkyPSIxIj48c3RvcCBvZmZzZXQ9IjAiIHN0b3AtY29sb3I9IiNGRkZGRkYiLz48c3RvcCBvZmZzZXQ9Ii41NSIgc3RvcC1jb2xvcj0iI0YwRURGRiIvPjxzdG9wIG9mZnNldD0iMSIgc3RvcC1jb2xvcj0iI0NEQzVGRiIvPjwvbGluZWFyR3JhZGllbnQ+PGxpbmVhckdyYWRpZW50IGlkPSJjIiB4MT0iMCIgeTE9IjAiIHgyPSIxIiB5Mj0iMSI+PHN0b3Agb2Zmc2V0PSIwIiBzdG9wLWNvbG9yPSIjOTQ1QkZEIi8+PHN0b3Agb2Zmc2V0PSIxIiBzdG9wLWNvbG9yPSIjNDUyOEQwIi8+PC9saW5lYXJHcmFkaWVudD48L2RlZnM+PHJlY3QgeD0iMTAwIiB5PSIxMDAiIHdpZHRoPSI4MjQiIGhlaWdodD0iODI0IiByeD0iMTg2IiBmaWxsPSJ1cmwoI2JnKSIgc3Ryb2tlPSIjRENEM0ZGIiBzdHJva2Utd2lkdGg9IjQiLz48Y2lyY2xlIGN4PSI1MTIiIGN5PSI1MTIiIHI9IjMzMCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjOTQ1QkZEIiBzdHJva2Utd2lkdGg9IjEwIiBvcGFjaXR5PSIuMjIiLz48Y2lyY2xlIGN4PSI1MTIiIGN5PSI1MTIiIHI9IjI2OCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjOTQ1QkZEIiBzdHJva2Utd2lkdGg9IjE0IiBvcGFjaXR5PSIuNDIiLz48Y2lyY2xlIGN4PSI1MTIiIGN5PSI1MTIiIHI9IjIwMCIgZmlsbD0idXJsKCNjKSIvPjxwYXRoIGQ9Ik0zOTIgNTIwaDU2bDM2LTk2IDU2IDE5MiAzNi05Nmg1NiIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjZmZmIiBzdHJva2Utd2lkdGg9IjM0IiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiLz48Y2lyY2xlIGN4PSI3NDUiIGN5PSIzMDAiIHI9IjMwIiBmaWxsPSIjQzIxQkJBIi8+PC9zdmc+" alt="">代理测试台</div>
  <div class="tabs">
    <button class="tab on" type="button" data-t="conn">代理检测</button>
    <button class="tab" type="button" data-t="unlock">网站解锁</button>
  </div>
  <div class="nav-r">
    <button class="nl" id="btn-history" type="button">历史记录</button>
    <button class="nl" id="btn-admin" type="button" hidden>管理</button>
    <span class="user" id="me-box" hidden><span class="avatar" id="me-av"></span><span id="me-name"></span></span>
    <button class="nl" id="btn-passwd" type="button" hidden>改密码</button>
    <button class="nl" id="btn-logout" type="button" hidden>退出</button>
  </div>
</div></nav>

<main>
  <div class="hero"><h1 id="h-title">代理检测</h1><p id="h-sub"></p></div>
  <div class="umode" id="ul-umode" hidden><button type="button" data-m="proxy">检测代理</button><button type="button" data-m="inv">库存选段<em>新</em></button></div>

  <div class="input">
    <div class="fld"><label for="proxy-input">代理 / IP(一行一条,静态 IP 可只填 IP)</label>
      <textarea id="proxy-input" spellcheck="false"
        placeholder="203.0.113.10&#10;gate.example.com:7777:user123:pass12345&#10;http://user123:pass12345@gate.example.com:7777"></textarea></div>
    <div class="fld"><div class="lbl-row"><label for="opt-targets">指定网站(选填,一行一个)</label>
      <button class="link" id="btn-addsite" type="button">+ 加入网站解锁</button></div>
      <textarea id="opt-targets" spellcheck="false" placeholder="https://www.tiktok.com"></textarea></div>
    <div class="act">
      <div class="opt"><label for="opt-timeout" style="color:var(--ink);font-weight:500">超时</label><input id="opt-timeout" type="number" value="10" min="2" max="60"> 秒</div>
      <button class="btn pri" id="btn-test" type="button">开始检测</button>
      <button class="btn sec" id="btn-myip" type="button">查本机出口 IP</button>
    </div>
  </div>

  <!-- ═══ 代理检测:连通性 + 归属地 ═══ -->
  <section id="v-conn">
    <div class="panel plain">
      <div class="ph"><h2>检测结果</h2><span class="meta"><span id="conn-sum">填好代理后点「开始检测」</span><button class="link" id="btn-copy" type="button" hidden>复制结果</button></span></div>
      <div id="conn-body" class="pcards"><div class="pempty">还没有结果</div></div>
    </div>
    <div class="panel" id="myip-panel" hidden>
      <div class="ph"><h2>本机出口 IP</h2><span class="meta">这台电脑(或测试台服务器)当前的出口</span></div>
      <table><tbody id="myip-body"></tbody></table>
    </div>
  </section>

  <!-- ═══ 网站解锁 ═══ -->
  <section id="v-unlock" hidden>
    <div class="exit">
      <span id="ul-exit">在上方填代理,点「开始解锁测试」。</span>
      <span class="opt">
        <select id="ul-proxy" aria-label="测试哪条代理"></select>
        <select id="ul-mode" aria-label="协议"><option value="auto">自动选协议</option><option value="http">HTTP 隧道</option><option value="socks5">SOCKS5</option></select>
        <button class="btn sec sm" id="ul-run" type="button">重新测试</button>
      </span>
    </div>
    <div class="toolbar"><div class="chips" id="ul-chips"></div><div class="sum" id="ul-sum"></div></div>
    <div class="grid" id="ul-grid"></div>
  </section>

  <!-- ═══ 库存选段:某地区哪些库存段能打开某个网站 ═══ -->
  <section id="v-inv" hidden>
    <div class="input inv-in">
      <div class="fld"><label>地区(库存)</label>
        <div class="combo" id="inv-combo"><button class="combo-btn" id="inv-region-btn" type="button"></button>
          <div class="combo-dd" id="inv-dd" hidden><input id="inv-q" placeholder="搜索国家或城市" autocomplete="off"><div class="combo-list" id="inv-opts"></div></div></div></div>
      <div class="fld"><label for="inv-site">网站</label><select id="inv-site" class="inv-sel"></select></div>
      <div class="inv-go"><button class="btn pri" id="inv-run" type="button">开始查询</button></div>
      <div class="inv-hint"><label class="chk"><input type="checkbox" id="inv-free" checked> 只测还有空闲 IP 的段</label><span id="inv-est"></span></div>
    </div>
    <div class="panel plain" id="inv-panel" hidden>
      <div class="ph"><h2>查询结果</h2><span class="meta" id="inv-sum"></span></div>
      <div id="inv-body"></div>
    </div>
  </section>
</main>

<aside class="drawer" id="drawer" hidden></aside>

<div id="modal" class="modal" hidden>
  <div class="modal-box">
    <div class="modal-head"><b id="modal-title"></b><button id="modal-close" class="link" type="button">关闭</button></div>
    <div id="modal-body"></div>
  </div>
</div>

<script>
(function () {
"use strict";
var $ = function (id) { return document.getElementById(id); };
var STEP_LABEL = { dns: "解析", tcp: "连接", http: "HTTP", https: "HTTPS", socks5: "SOCKS5", web: "访问" };
var VERDICT = { "full": "可用", "partial": "部分可用", "exit-blocked": "网站不通",
                "auth-fail": "认证失败", "fail": "不可用", "bad-input": "格式错误" };
var VERDICT_CLS = { "full": "t-ok", "partial": "t-warn", "exit-blocked": "t-warn",
                    "auth-fail": "t-bad", "fail": "t-bad", "bad-input": "t-fail" };
var AUTH_TXT = { "默认账密": "默认账密" };
var AUTH_LONG = { "默认账密": "只填了 IP,用的是环境变量里配置的默认端口和账密" };
var TITLES = {
  conn: ["代理检测", "HTTP / HTTPS / SOCKS5 能否连通,以及出口 IP 的国家、城市、运营商", "开始检测"],
  unlock: ["网站解锁", "代理能否打开客户常用网站:能否访问、地区限制、人机验证", "开始解锁测试"]
};

/* ── 小工具 ── */
function el(tag, cls, text) {
  var n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = text;
  return n;
}
function fmtMs(ms) {
  if (ms === null || ms === undefined) return "";
  return ms >= 1000 ? (ms / 1000).toFixed(1) + "s" : Math.round(ms) + "ms";
}
function maskLine(line) {
  if (line.indexOf("://") === -1) {
    var parts = line.split(":");
    if (parts.length >= 4 && /^\d+$/.test(parts[1])) return parts.slice(0, 3).join(":") + ":••••";
  }
  var at = line.lastIndexOf("@");
  if (at > -1) {
    var head = line.slice(0, at);
    var start = head.indexOf("://") > -1 ? head.indexOf("://") + 3 : 0;
    var firstColon = head.indexOf(":", start);
    if (firstColon > -1) return head.slice(0, firstColon + 1) + "••••" + line.slice(at);
  }
  return line;
}
var NOT_JSON = "服务器这次没有返回正常结果";
function api(path, body, _retried) {
  return fetch(path, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body)
  }).then(function (r) {
    return r.text().then(function (txt) {
      var data;
      try { data = JSON.parse(txt); } catch (e) { data = null; }
      if (data === null) {
        /* 网关错误页 / 空回复:多半是服务器一下子忙不过来,自动再试一次 */
        if (!_retried) return new Promise(function (ok) { setTimeout(ok, 1500); }).then(function () { return api(path, body, true); });
        throw new Error(NOT_JSON + "(HTTP " + r.status + ")。原因:服务器同时处理的请求太多,或刚好在重启 / 网络抖动,这次结果没传回来。办法:重测一次;一直这样请联系管理员。");
      }
      if (r.status === 401 && data && data.login) { location.reload(); }
      if (!r.ok) throw new Error((data && data.error) || ("HTTP " + r.status));
      return data;
    });
  }, function () {
    throw new Error("连不上测试台服务器。原因:你的网络断了,或服务器没在运行。办法:检查网络后刷新页面;仍打不开请联系管理员。");
  });
}
function getJSON(url) { return fetch(url).then(function (r) { return r.json(); }); }
function pool(items, n, fn) {
  var i = 0;
  function worker() {
    if (i >= items.length) return Promise.resolve();
    var idx = i++;
    return fn(items[idx], idx).then(worker);
  }
  var ws = [];
  for (var k = 0; k < Math.min(n, items.length); k++) ws.push(worker());
  return Promise.all(ws);
}
function flag(code) {
  if (!/^[A-Z]{2}$/.test(code || "") || code === "TW") return "";
  return String.fromCodePoint(0x1F1E6 + code.charCodeAt(0) - 65, 0x1F1E6 + code.charCodeAt(1) - 65) + " ";
}
function copyText(text, btn, label) {
  function flash() { btn.textContent = "已复制"; setTimeout(function () { btn.textContent = label; }, 1500); }
  if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(flash, flash);
  else { var ta = document.createElement("textarea"); ta.value = text; document.body.appendChild(ta); ta.select(); document.execCommand("copy"); ta.remove(); flash(); }
}
function inputLines() {
  return $("proxy-input").value.split("\n").map(function (s) { return s.trim(); }).filter(Boolean).slice(0, 200);
}
function targetsList() {
  return $("opt-targets").value.split("\n").map(function (s) { return s.trim(); }).filter(Boolean);
}
function hostOf(line) {
  var s = line.trim().replace(/^[a-z0-9]+:\/\//i, "").replace(/\/+$/, "");
  var at = s.lastIndexOf("@");
  if (at > -1) return s.slice(at + 1).split(":")[0];
  return s.split(":")[0];
}

/* ── 导航 ── */
var TAB = "conn";
function showTab(t) {
  TAB = t;
  document.querySelectorAll(".tab").forEach(function (b) { b.classList.toggle("on", b.dataset.t === t); });
  $("v-conn").hidden = t !== "conn";
  $("v-unlock").hidden = t !== "unlock";
  $("h-title").textContent = TITLES[t][0];
  $("h-sub").textContent = TITLES[t][1];
  if (!$("btn-test").disabled) $("btn-test").textContent = TITLES[t][2];
  $("btn-myip").hidden = t !== "conn";
  if (t !== "unlock") closeDrawer();
  if (t === "unlock") { loadUnlockSites().then(function () { syncProxyOptions(); renderUnlock(); if (INV.mode === "inv") invOpen(); }); }
  applyUMode();
}
document.querySelectorAll(".tab").forEach(function (b) {
  b.addEventListener("click", function () { showTab(b.dataset.t); });
});

/* ══════════ 库存选段:某地区(或全部)哪些库存段能打开某个网站 ══════════ */
var INV = { mode: (function () { try { return localStorage.getItem("pt_umode") || "proxy"; } catch (e) { return "proxy"; } })(),
  segs: null, err: "", loading: false, region: "*", siteId: "", run: null, cache: {}, onlyOk: false };
var INV_PARALLEL = 8, INV_CACHE_MS = 30 * 60 * 1000;
function EN() { return false; }
function invTr(s) { return s; }
function COUNTRY_NAME_EN(cc) { return COUNTRY_NAME[cc] || cc; }
function regionCC(region) {
  var name = String(region || "").split("-")[0];
  for (var k in COUNTRY_NAME) if (COUNTRY_NAME[k] === name) return k;
  return "";
}
function invRankOf(res) { return res.status === "ok" ? "ok" : res.status === "warn" ? "warn" : res.status === "no" ? "no" : "fail"; }
function applyUMode() {
  var inv = TAB === "unlock" && INV.mode === "inv";
  $("ul-umode").hidden = TAB !== "unlock";
  [].forEach.call($("ul-umode").children, function (b) { b.classList.toggle("on", b.dataset.m === (INV.mode === "inv" ? "inv" : "proxy")); });
  document.querySelector("main > .input:not(.inv-in)").hidden = inv;
  $("v-unlock").hidden = TAB !== "unlock" || inv;
  $("v-inv").hidden = !inv;
  if (inv) closeDrawer();
}
[].forEach.call($("ul-umode").children, function (b) {
  b.addEventListener("click", function () {
    INV.mode = b.dataset.m; try { localStorage.setItem("pt_umode", INV.mode); } catch (e) {}
    applyUMode(); if (INV.mode === "inv") invOpen();
  });
});
function invCountry(x) { return String(x.region || "").split("-")[0] || "?"; }
function invCity(x) { var r = String(x.region || ""), i = r.indexOf("-"); return i > -1 ? r.slice(i + 1) : ""; }
function invCC(x) { return regionCC(x.region) || x.ip_country_code || ""; }
function invCountryName(x) { return invCountry(x); }
function invCityName(x) { var c = invCity(x); return c ? (EN() ? invTr(c) : c) : ""; }
function invPlace(x) { var c = invCityName(x); return invCountryName(x) + (c ? " · " + c : ""); }
function invUsable() {
  var free = $("inv-free").checked;
  return (INV.segs || []).filter(function (x) { return !free || (x.ip_free === null || x.ip_free === undefined || x.ip_free > 0); });
}
function invMatch(x, key) {
  if (key === "*") return true;
  if (key.indexOf("C:") === 0) return invCountry(x) === key.slice(2);
  return x.region === key.slice(2);
}
function invRegionLabel(key) {
  if (key === "*") return EN() ? "All regions" : "全部地区";
  var x = (INV.segs || []).filter(function (s) { return invMatch(s, key); })[0];
  if (!x) return key.slice(2);
  if (key.indexOf("C:") === 0) return flag(invCC(x)) + invCountryName(x) + (EN() ? " (all cities)" : "(全部城市)");
  return flag(invCC(x)) + invPlace(x);
}
function invOpen() {
  if (!UL.sites) return;
  fillInvSites();
  if (INV.segs || INV.loading) { renderInvForm(); return; }
  INV.loading = true; INV.err = ""; renderInvForm();
  api("/api/inventory", {}).then(function (d) {
    INV.loading = false;
    if (!d.ok) { INV.err = d.error || "查不到库存"; } else INV.segs = d.list || [];
    renderInvForm();
  }, function (e) { INV.loading = false; INV.err = (e && e.message) || String(e); renderInvForm(); });
}
function fillInvSites() {
  var sel = $("inv-site"); if (sel.options.length && sel.dataset.n === String(UL.sites.length)) return;
  sel.innerHTML = ""; sel.dataset.n = String(UL.sites.length);
  var groups = {};
  UL.sites.forEach(function (s) { (groups[s.group || "其他"] = groups[s.group || "其他"] || []).push(s); });
  Object.keys(groups).forEach(function (g) {
    var og = document.createElement("optgroup"); og.label = invTr(g);
    groups[g].forEach(function (s) { var o = document.createElement("option"); o.value = s.id; o.textContent = s.name + ((s.domains || [])[0] ? "  ·  " + s.domains[0] : ""); og.appendChild(o); });
    sel.appendChild(og);
  });
  var want = INV.siteId || (function () { try { return localStorage.getItem("pt_inv_site"); } catch (e) { return ""; } })();
  if (want && UL.sites.some(function (s) { return s.id === want; })) sel.value = want;
  INV.siteId = sel.value;
}
$("inv-site").addEventListener("change", function () { INV.siteId = this.value; try { localStorage.setItem("pt_inv_site", INV.siteId); } catch (e) {} renderInvForm(); });
$("inv-free").addEventListener("change", function () { renderInvForm(); });
function renderInvForm() {
  var btn = $("inv-region-btn"); btn.innerHTML = "";
  if (INV.loading) { btn.appendChild(el("span", "cnt busy-dot", EN() ? "Loading inventory…" : "正在读库存…")); }
  else if (INV.err) { btn.appendChild(el("span", "fail-t", INV.err)); }
  else {
    var us = invUsable(), n = us.filter(function (x) { return invMatch(x, INV.region); }).length;
    btn.appendChild(el("span", null, invRegionLabel(INV.region)));
    if (INV.region === "*") {
      var cs = {}; us.forEach(function (x) { cs[invCountry(x)] = 1; });
      btn.appendChild(el("span", "cnt", EN() ? Object.keys(cs).length + " countries · " + n + " ranges" : Object.keys(cs).length + " 国 · " + n + " 段"));
    } else btn.appendChild(el("span", "cnt", EN() ? n + " ranges" : n + " 个段"));
    var secs = Math.max(5, Math.round(Math.ceil(n / INV_PARALLEL) * 3.5));
    var t = secs < 60 ? secs + (EN() ? " s" : " 秒") : Math.round(secs / 30) / 2 + (EN() ? " min" : " 分钟");
    $("inv-est").textContent = EN() ? "Each range is tested once with its sample IP (.2) · " + n + " ranges, about " + t + " · ranges tested in the last 30 min reuse their result"
      : "每段用代表 IP(.2)测一次 · " + n + " 个段约 " + t + " · 30 分钟内测过的段直接用上次结果";
  }
  var r = INV.run, busy = r && !r.done;
  var rb = $("inv-run"); rb.textContent = busy ? (EN() ? "Stop" : "停止") : (EN() ? "Start" : "开始查询");
  rb.className = "btn " + (busy ? "sec" : "pri"); rb.disabled = !INV.segs || !INV.siteId;
}
/* 地区下拉:全部 / 国家(全部城市)/ 城市,可搜索 */
function invRegionTree() {
  var us = invUsable(), byC = {}, order = [];
  us.forEach(function (x) {
    var c = invCountry(x);
    if (!byC[c]) { byC[c] = { name: c, x: x, n: 0, free: 0, regions: {} }; order.push(c); }
    var o = byC[c]; o.n++; o.free += x.ip_free || 0;
    var rg = o.regions[x.region] = o.regions[x.region] || { key: x.region, x: x, n: 0, free: 0 }; rg.n++; rg.free += x.ip_free || 0;
  });
  order.sort(function (a, b) { return byC[b].n - byC[a].n; });
  return { total: us.length, countries: order.map(function (c) { return byC[c]; }) };
}
function renderInvOpts() {
  var q = $("inv-q").value.trim().toLowerCase(), box = $("inv-opts"), tree = invRegionTree();
  box.innerHTML = "";
  function opt(cls, key, label, cnt) {
    var o = el("div", "combo-opt " + cls + (INV.region === key ? " on" : "")); o.appendChild(el("span", null, label)); o.appendChild(el("span", "cnt", cnt));
    o.addEventListener("click", function () { INV.region = key; closeInvDD(); renderInvForm(); }); box.appendChild(o);
  }
  var nC = tree.countries.length;
  opt("all", "*", EN() ? "All regions" : "全部地区", EN() ? nC + " countries · " + tree.total + " ranges" : nC + " 国 · " + tree.total + " 段");
  var hit = 0;
  function freeTxt(f) { return EN() ? " · " + f.toLocaleString() + " free" : " · 空闲 " + f.toLocaleString(); }
  tree.countries.forEach(function (c) {
    var hay = [c.name, invCountryName(c.x), invCC(c.x)].join(" ").toLowerCase();
    var regs = Object.keys(c.regions).map(function (k) { return c.regions[k]; }).sort(function (a, b) { return b.n - a.n; });
    var cityHit = regs.filter(function (r) { var cn = invCity(r.x); return cn && (cn.toLowerCase().indexOf(q) > -1 || invCityName(r.x).toLowerCase().indexOf(q) > -1); });
    var cHit = !q || hay.indexOf(q) > -1;
    if (!cHit && !cityHit.length) return;
    hit++;
    var single = regs.length === 1 && !invCity(regs[0].x);
    if (single) { opt("", "R:" + regs[0].key, flag(invCC(c.x)) + invCountryName(c.x), (EN() ? c.n + " ranges" : c.n + " 段") + freeTxt(c.free)); return; }
    opt("", "C:" + c.name, flag(invCC(c.x)) + invCountryName(c.x) + (EN() ? " (all cities)" : "(全部城市)"), (EN() ? c.n + " ranges" : c.n + " 段") + freeTxt(c.free));
    if (q || regs.length <= 12) (cHit ? regs : cityHit).forEach(function (r) {
      opt("sub", "R:" + r.key, invCityName(r.x) || invCountryName(r.x), (EN() ? r.n + " ranges" : r.n + " 段") + freeTxt(r.free));
    });
  });
  if (!hit) box.appendChild(el("div", "combo-empty", EN() ? "No matching region" : "没有匹配的地区"));
}
function closeInvDD() { $("inv-dd").hidden = true; $("inv-region-btn").classList.remove("open"); }
$("inv-region-btn").addEventListener("click", function () {
  if (!INV.segs) { if (INV.err) { INV.segs = null; INV.err = ""; invOpen(); } return; }
  var dd = $("inv-dd"); if (!dd.hidden) { closeInvDD(); return; }
  dd.hidden = false; this.classList.add("open"); $("inv-q").value = ""; renderInvOpts(); $("inv-q").focus();
});
$("inv-q").addEventListener("input", renderInvOpts);
$("inv-q").addEventListener("keydown", function (e) {
  if (e.key === "Escape") closeInvDD();
  if (e.key === "Enter") { var f = $("inv-opts").querySelector(".combo-opt:not(.all)") || $("inv-opts").querySelector(".combo-opt"); if (f) f.click(); }
});
document.addEventListener("click", function (e) { if (!$("inv-dd").hidden && !$("inv-combo").contains(e.target)) closeInvDD(); });

/* 开始 / 停止 */
$("inv-run").addEventListener("click", function () {
  var r = INV.run;
  if (r && !r.done) { r.stopped = true; renderInv(); renderInvForm(); return; }
  var s = UL.sites.filter(function (x) { return x.id === INV.siteId; })[0]; if (!s) return;
  var segs = invUsable().filter(function (x) { return invMatch(x, INV.region); });
  segs.sort(function (a, b) { return (invCountry(a) < invCountry(b) ? -1 : invCountry(a) > invCountry(b) ? 1 : 0) || (b.ip_free || 0) - (a.ip_free || 0); });
  var t = new Date(), p2 = function (n) { return (n < 10 ? "0" : "") + n; };
  r = INV.run = { site: s, region: INV.region, rows: segs.map(function (x) { return { seg: x, res: null, exit: null, ms: null }; }),
    done: false, stopped: false, open: {}, at: p2(t.getMonth() + 1) + "-" + p2(t.getDate()) + " " + p2(t.getHours()) + ":" + p2(t.getMinutes()) };
  var cs = {}; r.rows.forEach(function (x) { cs[invCountry(x.seg)] = 1; });
  r.grouped = Object.keys(cs).length > 1;
  if (!r.grouped || r.rows.length <= 40) Object.keys(cs).forEach(function (c) { r.open[c] = true; });
  else r.open[invCountry(r.rows[0].seg)] = true;
  INV.onlyOk = false;
  $("inv-panel").hidden = false; renderInv(); renderInvForm();
  pool(r.rows, INV_PARALLEL, function (row) { return r.stopped ? Promise.resolve() : invTest(r, row); })
    .then(function () { r.done = true; if (INV.run === r) { renderInv(); renderInvForm(); } });
});
var invTimer = null;
function invRender() { if (invTimer) return; invTimer = setTimeout(function () { invTimer = null; renderInv(); }, 250); }
function invTest(r, row, force) {
  var s = r.site, ip = row.seg.check_ip, ck = row.seg.ip_segment + "|" + s.id, hit = INV.cache[ck];
  if (!force && hit && Date.now() - hit.t < INV_CACHE_MS) { row.res = hit.res; row.exit = hit.exit; row.ms = hit.ms; row.cached = true; invRender(); return Promise.resolve(); }
  row.res = null; row.exit = null; row.ms = null; row.cached = false; row.running = true; invRender();
  var t0 = Date.now();
  var prep = api("/api/unlock/prepare", { proxy: ip, mode: "auto" }).then(function (d) { row.exit = d.ok ? (d.exit || {}) : { err: d.error || "连不上" }; invRender(); }, function () { row.exit = { err: "连不上" }; });
  var run = api("/api/unlock/site", { proxy: ip, modes: ["http", "socks5"], site: s.id, timeout: +$("opt-timeout").value || 10 })
    .catch(function (e) { return { status: "fail", label: "没拿到结果", detail: (e && e.message) || "" }; })
    .then(function (res) {
      row.ms = Date.now() - t0; row.res = res; invRender();
    });
  return Promise.all([prep, run]).then(function () {
    row.running = false; invRender();
    if (row.res && row.res.status !== "fail") INV.cache[ck] = { res: row.res, exit: row.exit, ms: row.ms, t: Date.now() };
  });
}
function invRank(row) { return row.res ? invRankOf(row.res) : (row.running ? "run" : "pend"); }
var INV_ORDER = { ok: 0, okff: 1, warn: 2, no: 3, fail: 4, run: 5, pend: 6 };
function invResTag(row) {
  var rk = invRank(row), r = row.res, box = el("div");
  var m = { ok: ["ok", "能打开"], okff: ["ok", "浏览器能打开"], warn: ["warn", "要验证"], no: ["bad", "打不开"], fail: ["grey", "没测成"],
    run: ["pend busy-dot", "测试中"], pend: ["grey", "排队中"] }[rk];
  box.appendChild(ctag(m[0] + " st", m[1]));
  if (r && (rk === "warn" || rk === "no" || rk === "fail")) { var d = r.detail || r.label || ""; if (d) { var sp = el("span", "sub", d.length > 60 ? d.slice(0, 60) + "…" : d); sp.title = d; box.appendChild(sp); } }
  return box;
}
function invCounts(rows) {
  var c = { ok: 0, warn: 0, no: 0, left: 0 };
  rows.forEach(function (x) { var k = invRank(x); if (k === "ok" || k === "okff") c.ok++; else if (k === "warn") c.warn++; else if (k === "no" || k === "fail") c.no++; else c.left++; });
  return c;
}
function invSegText(x) { return x.ip_segment + ".0/24"; }
function renderInv() {
  var r = INV.run, body = $("inv-body"), sum = $("inv-sum"); if (!r) return;
  body.innerHTML = ""; sum.innerHTML = "";
  var c = invCounts(r.rows), tools = el("span", "inv-tools");
  tools.appendChild(ctag("ok", (EN() ? "Works " : "能打开 ") + c.ok));
  if (c.warn) tools.appendChild(ctag("warn", (EN() ? "Needs check " : "要验证 ") + c.warn));
  tools.appendChild(ctag("bad", (EN() ? "Blocked " : "打不开 ") + c.no));
  if (c.left) tools.appendChild(ctag("grey", (EN() ? "Left " : "待测 ") + c.left));
  var only = linkBtn(INV.onlyOk ? (EN() ? "Show all" : "显示全部") : (EN() ? "Only working" : "只看能打开的"), function () { INV.onlyOk = !INV.onlyOk; renderInv(); });
  tools.appendChild(only);
  var okRows = r.rows.filter(function (x) { var k = invRank(x); return k === "ok" || k === "okff"; });
  if (okRows.length) {
    var cl = EN() ? "Copy working ranges" : "复制能打开的段", cp = linkBtn(cl, function () { copyText(okRows.map(function (x) { return invSegText(x.seg); }).join("\n"), cp, cl); });
    tools.appendChild(cp);
  }
  sum.appendChild(tools);
  var box = el("div", "inv-box"), done = r.rows.length - c.left;
  var pg = el("div", "inv-prog"), pi = el("i"); pi.style.width = (r.rows.length ? Math.round(done / r.rows.length * 100) : 0) + "%"; pg.appendChild(pi); box.appendChild(pg);
  var meta = el("div", "inv-meta");
  function mi(k, v, cls) { var x = el("span", cls); x.appendChild(el("span", "k", k)); x.appendChild(el("span", null, v)); meta.appendChild(x); }
  if (!r.done && !r.stopped) {
    var left = Math.max(5, Math.round(Math.ceil(c.left / INV_PARALLEL) * 3.5));
    meta.appendChild(el("span", "busy-dot", EN() ? "Testing " + done + " / " + r.rows.length + " ranges · about " + (left < 60 ? left + " s" : Math.round(left / 30) / 2 + " min") + " left"
      : "正在测 " + done + " / " + r.rows.length + " 个段 · 还要约 " + (left < 60 ? left + " 秒" : Math.round(left / 30) / 2 + " 分钟")));
  } else {
    mi(EN() ? "Site" : "网站", r.site.name); mi(EN() ? "Region" : "地区", invRegionLabel(r.region));
    mi(EN() ? "Tested" : "已测", done + " / " + r.rows.length + (EN() ? " ranges" : " 个段") + (r.stopped && c.left ? (EN() ? " (stopped)" : "(已停止)") : ""));
    var fr = okRows.reduce(function (a, x) { return a + (x.seg.ip_free || 0); }, 0);
    mi(EN() ? "Free IPs in working ranges" : "能打开的段空闲 IP", fr.toLocaleString());
  }
  mi(EN() ? "Tested at" : "测于", r.at, "r");
  box.appendChild(meta);
  if (!r.rows.length) { box.appendChild(el("div", "inv-empty", EN() ? "No inventory ranges in this region" : "这个地区没有可测的库存段")); body.appendChild(box); return; }
  var tb = el("table", "inv-tab"), hd = el("tr");
  [EN() ? "IP range" : "IP 段", EN() ? "Region" : "地区", EN() ? "Type" : "类型", EN() ? "Free" : "空闲", EN() ? "Result" : "结果", EN() ? "Exit seen" : "实测出口", EN() ? "Time" : "耗时", ""]
    .forEach(function (h) { hd.appendChild(el("th", null, h)); });
  tb.appendChild(hd);
  var groups = {}, order = [];
  r.rows.forEach(function (x) { var g = invCountry(x.seg); if (!groups[g]) { groups[g] = []; order.push(g); } groups[g].push(x); });
  order.sort(function (a, b) { var ca = invCounts(groups[a]), cb = invCounts(groups[b]); return cb.ok - ca.ok || groups[b].length - groups[a].length; });
  order.forEach(function (g) {
    var rows = groups[g];
    if (r.grouped) {
      var gc = invCounts(rows), gr = el("tr", "grp"), td = el("td"); td.colSpan = 8;
      td.appendChild(document.createTextNode(flag(invCC(rows[0].seg)) + invCountryName(rows[0].seg)));
      var parts = [(EN() ? rows.length + " ranges" : rows.length + " 段")];
      if (gc.ok) parts.push((EN() ? "works " : "能打开 ") + gc.ok); if (gc.warn) parts.push((EN() ? "needs check " : "要验证 ") + gc.warn);
      if (gc.no) parts.push((EN() ? "blocked " : "打不开 ") + gc.no); if (gc.left) parts.push((EN() ? "left " : "待测 ") + gc.left);
      td.appendChild(el("span", "gs", parts.join(" · ")));
      td.appendChild(el("span", "gt", r.open[g] ? (EN() ? "Collapse" : "收起") : (EN() ? "Expand" : "展开")));
      gr.addEventListener("click", function () { r.open[g] = !r.open[g]; renderInv(); });
      gr.appendChild(td); tb.appendChild(gr);
      if (!r.open[g]) return;
    }
    rows.slice().sort(function (a, b) { return INV_ORDER[invRank(a)] - INV_ORDER[invRank(b)] || (b.seg.ip_free || 0) - (a.seg.ip_free || 0); }).forEach(function (row) {
      var x = row.seg, rk = invRank(row);
      if (INV.onlyOk && rk !== "ok" && rk !== "okff") return;
      var tr = el("tr", rk === "pend" ? "dim" : "");
      var c1 = el("td"); c1.appendChild(el("span", "mono", invSegText(x))); c1.appendChild(el("span", "sub mono", maskLine(x.check_ip))); tr.appendChild(c1);
      tr.appendChild(el("td", null, invCityName(x) || invCountryName(x)));
      tr.appendChild(el("td", null, x.type || "—"));
      tr.appendChild(el("td", null, x.ip_free === null || x.ip_free === undefined ? "—" : String(x.ip_free)));
      var c5 = el("td"); c5.appendChild(invResTag(row)); tr.appendChild(c5);
      var c6 = el("td");
      if (!row.exit) c6.appendChild(el("span", "sub", rk === "pend" ? "—" : "…"));
      else if (row.exit.err) c6.appendChild(el("span", "sub", "—"));
      else {
        var cc = row.exit.country || "";
        c6.appendChild(el("span", null, flag(cc) + (EN() ? (COUNTRY_NAME_EN(cc) || cc) : (COUNTRY_NAME[cc] || cc))));
        var reg = invCC(x); if (cc && reg && cc !== reg) { var w = el("div", "warnc", EN() ? "⚠ Differs from inventory" : "⚠ 与库存地区不符"); w.title = x.region; c6.appendChild(w); }
      }
      tr.appendChild(c6);
      var c7 = el("td", "sub"); c7.textContent = row.ms !== null ? fmtMs(row.ms) + (row.cached ? (EN() ? " · cached" : " · 缓存") : "") : ""; tr.appendChild(c7);
      var c8 = el("td"), acts = el("div", "acts");
      if (rk === "ok" || rk === "okff") { var cl = EN() ? "Copy" : "复制", cb = linkBtn(cl, function () { copyText(invSegText(x), cb, cl); }); acts.appendChild(cb); }
      if (row.res && !row.running) acts.appendChild(linkBtn(EN() ? "Retest" : "重测", function () { invTest(r, row, true); }));
      c8.appendChild(acts); tr.appendChild(c8);
      tb.appendChild(tr);
    });
  });
  box.appendChild(tb); body.appendChild(box);
}

/* ══════════ 代理检测 ══════════ */
var CONN = [];   /* 每行:{input, data(连通性结果), geo(归属地), open} */
var IPDATA = []; /* 本机出口 */

function protoCell(data) {
  var box = el("div", "proto");
  ["http", "https", "socks5"].forEach(function (k) {
    var s = (data && data.steps || []).filter(function (x) { return x.key === k; })[0];
    var sp = el("span", s ? (s.ok ? "y" : "n") : "", (s ? (s.ok ? "✓ " : "✕ ") : "· ") + STEP_LABEL[k]);
    if (s) sp.title = s.ok ? fmtMs(s.ms) : (s.error || "不通");
    box.appendChild(sp);
  });
  return box;
}

/* IP 风险:公开数据库(ip-api.com)是否把出口 IP 标成代理 / 机房 / 移动网络 */
var RISK_TIP = "公开 IP 数据库(ip-api.com)把这个 IP 标成了代理 / VPN。网站能打开不代表账号能登录:X、Facebook、Instagram、LinkedIn、TikTok 等登录时会按 IP 打风险分,被标记的 IP 容易登录失败或触发风控。各家数据库结果不一样,仅供参考。";
function riskTags(risk) {
  if (!risk) return [];
  var out = [];
  if (risk.proxy) { var t = el("span", "tag t-warn", "⚠ 被标为代理"); t.title = RISK_TIP; out.push(t); }
  if (risk.hosting) { var h = el("span", "tag t-g", "机房 IP"); h.title = "公开 IP 数据库把这个 IP 标成机房 / 云服务器 IP,风控更严的网站可能拒绝"; out.push(h); }
  if (risk.mobile) out.push(el("span", "tag t-g", "移动网络"));
  if (!out.length) { var o = el("span", "tag t-ok", "未被标记"); o.title = "公开 IP 数据库(ip-api.com)没有把这个 IP 标成代理或机房 IP"; out.push(o); }
  return out;
}
function riskText(risk) {
  if (!risk) return "";
  var a = [];
  if (risk.proxy) a.push("被标为代理");
  if (risk.hosting) a.push("机房 IP");
  if (risk.mobile) a.push("移动网络");
  return a.length ? a.join("、") : "未被标记";
}

/* ── IP 质量(欺诈分 / 黑名单 / 多库地区对比 / IPQS / 测速) ── */
var LV_CLS = { low: "t-ok", medium: "t-warn", high: "t-bad", very_high: "t-bad" };
var LV_TXT = { low: "低风险", medium: "中风险", high: "高风险", very_high: "极高风险" };
function scoreTag(prefix, score, level, tip) {
  var t = el("span", "tag " + (LV_CLS[level] || "t-g"), prefix + " " + score + " · " + (LV_TXT[level] || ""));
  if (tip) t.title = tip;
  return t;
}
function qText(q) {
  if (!q) return ["", ""];
  var sc = q.scam || {}, gc = q.geo_compare || {};
  return [sc.score !== undefined ? sc.score + "(" + (LV_TXT[sc.level] || "") + ")" : "",
          gc.n > 1 ? (gc.consistent ? "一致" : "不一致:" + gc.rows.map(function (r) { return r.source + " " + r.cc; }).join(" / ")) : ""];
}
function qBtn(text, onClick) { var b = el("button", "link", text); b.type = "button"; b.addEventListener("click", onClick); return b; }
/* 测速会占代理带宽:排队执行,换一批代理时旧的排队作废 */
var XQ = { speed: { limit: 2, run: 0, list: [] }, ipqs: { limit: 2, run: 0, list: [] }, egress: { limit: 2, run: 0, list: [] }, isp: { limit: 3, run: 0, list: [] } };
var RUN_GEN = 0;
function runExtra(row, which) {
  var ip = qIp(row); if (!ip) return;
  row.x = row.x || {};
  if (row.x[which] === "pending" || row.x[which] === "queued") return;
  row.x[which] = "queued"; renderConn();
  XQ[which].list.push({ row: row, gen: RUN_GEN }); xqNext(which);
}
function xqNext(which) {
  var q = XQ[which];
  while (q.run < q.limit && q.list.length) {
    var it = q.list.shift();
    if (it.gen !== RUN_GEN && CONN.indexOf(it.row) < 0) continue;  /* 已经换了一批代理 */
    (function (row) {
      q.run++; row.x[which] = "pending"; renderConn();
      var req = which === "speed" ? api("/api/speed", { proxy: row.input })
              : which === "egress" ? api("/api/egress", { proxy: row.input })
              : which === "isp" ? api("/api/isp", { proxy: row.input, ip: qIp(row), cc: (row.geo || {}).country || "" })
                                  : api("/api/quality/extra", { ip: qIp(row), which: which });
      req.catch(function (e) { return { error: (e && e.message) || String(e) }; })
         .then(function (r) { row.x[which] = r; q.run--; renderConn(); saveHistory(); xqNext(which); });
    })(it.row);
  }
}
function runQuality(row) {
  var ip = qIp(row); if (!ip) return Promise.resolve();
  row.q = "pending"; renderConn();
  return api("/api/quality", { ip: ip, proxy: row.input })  /* 综合评分要经代理查; 服务器同时查归属地、欺诈分、各家地区库 */
    .catch(function (e) { return { error: (e && e.message) || String(e) }; })
    .then(function (q) {
      if (q && q.geo && !q.geo.error) row.geo = q.geo;
      if (q) delete q.geo;
      row.q = q; renderConn();
    });
}
function qIp(row) { var d = row.data || {}; return (d.exit && d.exit.ip) || ""; }

/* ── 结果卡片:卡片头 = 连通性;下面 3 块 = 欺诈分 / 地区 / 速度 ── */
var LV_TAG = { low: ["ok", "低风险"], medium: ["warn", "中风险"], high: ["bad", "高风险"], very_high: ["bad", "极高风险"] };
var LV_COLOR = { low: "var(--ok)", medium: "var(--warn)", high: "var(--bad)", very_high: "var(--bad)" };
function ctag(cls, text, tip) { var t = el("span", "ctag " + cls, text); if (tip) t.title = tip; return t; }
function tile(title, meta, hot) {
  var t = el("div", "ctile" + (hot ? " hot" : "")), h = el("div", "cth");
  h.appendChild(el("b", null, title));
  if (meta) { if (typeof meta === "string") h.appendChild(el("span", "cmeta", meta)); else h.appendChild(meta); }
  t.appendChild(h); return t;
}
function hero(v, unit, color, tagNode) {
  var h = el("div", "chero"), s = el("span", "v", String(v));
  if (color) s.style.color = color;
  h.appendChild(s); if (unit) h.appendChild(el("span", "u", unit)); if (tagNode) h.appendChild(tagNode);
  return h;
}
function crow(parent, name, val, cls) {
  var r = el("div", "cr"); r.appendChild(el("span", "n", name));
  if (val && val.nodeType) r.appendChild(val); else r.appendChild(el("span", cls || null, val));
  parent.appendChild(r); return r;
}
function tagsBox(list) { var b = el("span", "ctags"); list.forEach(function (t) { b.appendChild(t); }); return b; }
function skel(t, n) { for (var i = 0; i < n; i++) { var s = el("div", "cskel"); s.style.width = [55, 90, 70, 80][i % 4] + "%"; t.appendChild(s); } }
function actBtn(text, fn) { var b = el("button", "cbtn", text); b.type = "button"; b.addEventListener("click", fn); return b; }
function linkBtn(text, fn) { var b = el("button", "link", text); b.type = "button"; b.addEventListener("click", fn); return b; }

function onemsRows(rows, row, om, t) {
  /* 综合评分 + 用途(Scamalytics 失败时也单独显示) */
  var omOk = om && !om.error && om.score !== undefined && om.score !== null;
  if (omOk) {
    var gcls = { A: "ok", B: "ok", C: "warn", D: "bad", E: "bad", F: "bad" }[om.grade] || "grey";
    var ob = el("span", "ctags");
    ob.appendChild(ctag(gcls, om.grade + " 级 · " + om.score, "汇总十几个 IP 情报源和 9 个 DNS 黑名单的评分,满分 100,越高越干净(来自 ipqs.1ms.dog)"));
    if (om.native === true) ob.appendChild(ctag("ok", "原生 IP", "注册地和实际位置一致(" + (om.reg_cc || "") + ")"));
    else if (om.native === false) ob.appendChild(ctag("warn", "广播 IP", "注册地 " + (om.reg_cc || "?") + ",实际在 " + (om.cc || "?")));
    var ol = el("a", "link", "详情"); ol.href = om.link; ol.target = "_blank"; ol.rel = "noopener"; ob.appendChild(ol);
    crow(rows, "综合评分", ob);
    var uses = om.uses || [], badU = uses.filter(function (u) { return u.lv === "bad"; }), warnU = uses.filter(function (u) { return u.lv === "warn"; });
    var tip = uses.map(function (u) { return (u.lv === "good" ? "✓ " : u.lv === "bad" ? "✗ " : "? ") + u.name + ":" + (u.why || u.lv_text); }).join("\n");
    var ut = badU.map(function (u) { return ctag("bad", "不适合" + u.name, u.why); });
    if (warnU.length) ut.push(ctag("warn", warnU.length === 1 ? "需注意" + warnU[0].name : warnU.length + " 项需注意", warnU.map(function (u) { return u.name + ":" + u.why; }).join("\n")));
    if (!ut.length && uses.length) ut.push(ctag("ok", "都适合"));
    if (ut.length) crow(rows, "用途", tagsBox(ut)).title = tip;
    if (om.grade && "CDEF".indexOf(om.grade) >= 0) t.classList.add("hot");
  } else if (om && om.error) {
    var rot = /^轮换代理/.test(om.error), oe = el("span", "ctags"); oe.appendChild(el("span", rot ? "sub" : "fail-t", om.error));
    if (qIp(row) && !rot) oe.appendChild(linkBtn("重查", function () { runQuality(row).then(saveHistory); }));
    crow(rows, "综合评分", oe);
  }
}
function fraudTile(row) {
  var q = row.q, sc = (q && q.scam) || {}, x = row.x || {};
  if (sc.error) {
    var te = tile("欺诈分", "Scamalytics", false); te.appendChild(hero("—", "/ 100")); te.appendChild(el("div", "cnote fail-t", sc.error));
    if (q && q.onems) { var r0 = el("div", "crows"); te.appendChild(r0); onemsRows(r0, row, q.onems, te); }
    return te;
  }
  var bl = sc.blacklists || [], hot = sc.level !== "low" || bl.length > 0;
  var hm = "Scamalytics";
  if (sc.url) { hm = el("a", "cmeta clink", "Scamalytics ↗"); hm.href = sc.url; hm.target = "_blank"; hm.rel = "noopener"; hm.title = "在 Scamalytics 打开这个 IP"; }
  var t = tile("欺诈分", hm, hot), lv = LV_TAG[sc.level] || ["grey", ""];
  t.appendChild(hero(sc.score, "/ 100", LV_COLOR[sc.level], ctag(lv[0], lv[1])));
  var m = el("div", "cmeter"), b = el("b"); b.style.width = Math.max(2, sc.score) + "%"; b.style.background = LV_COLOR[sc.level] || "var(--ink3)";
  m.appendChild(b); [25, 50, 75].forEach(function (p) { var i = el("i"); i.style.left = p + "%"; m.appendChild(i); }); t.appendChild(m);
  var sca = el("div", "cscale"); ["0", "25", "50", "75", "100"].forEach(function (s) { sca.appendChild(el("span", null, s)); }); t.appendChild(sca);
  var rows = el("div", "crows"); t.appendChild(rows);
  /* 2026-11-30 精简:黑名单合并(Scamalytics 5 个 + DNS 9 个);去掉 ip-api 行(已算进综合评分);用途只列有问题的 */
  var om = q && q.onems, omOk = om && !om.error && om.score !== undefined && om.score !== null;
  var blAll = bl.concat(omOk ? (om.dnsbl_listed || []) : []), blN = 5 + (omOk ? (om.dnsbl_total || 0) : 0);
  var blv = blAll.length ? tagsBox(blAll.map(function (n) { return ctag("bad", n); })) : el("span", null, "0 / " + blN);
  crow(rows, "黑名单", blv).title = "Firehol、IP2Proxy、IPsum、Spamhaus、X4Bnet" + (omOk ? ";SpamCop、DroneBL、Barracuda、PSBL、Mailspike、UCEPROTECT 等 DNS 黑名单" : "");
  var flags = (sc.proxy_flags || []).map(function (f) { return ctag(/公共|Tor/.test(f) ? "bad" : "warn", f); });
  if (sc.datacenter === "Yes") flags.push(ctag("warn", "机房"));
  if (sc.residential_proxy) flags.push(ctag("warn", "代理网络", "Scamalytics 见过这个 IP 在代理网络里被使用" + (sc.rp_last_seen ? ",最近 " + sc.rp_last_seen : "")));
  crow(rows, "代理识别", flags.length ? tagsBox(flags) : ctag("ok", "未识别"));
  onemsRows(rows, row, om, t);
  if (ME.ipqs || x.ipqs) {
    var xi = x.ipqs, v;
    if (!xi) v = linkBtn("查 IPQS", function () { runExtra(row, "ipqs"); });
    else if (xi === "pending" || xi === "queued") v = el("span", "busy-dot sub", "查询中");
    else if (xi.error) { v = el("span", "fail-t", xi.error); v.title = xi.error; }
    else { var l2 = LV_TAG[xi.level] || ["grey", ""]; v = tagsBox([ctag(l2[0], xi.score + " · " + l2[1])].concat((xi.flags || []).map(function (f) { return ctag("warn", f); }))); }
    crow(rows, "IPQS", v);
  }
  return t;
}

function geoTile(row) {
  var gc = (row.q && row.q.geo_compare) || {}, rs = gc.rows || [];
  var bad = rs.filter(function (r) { return r.mismatch; }).length;
  var meta = gc.n > 1 ? ctag(bad ? "bad" : "ok", bad ? bad + " 库不一致" : "一致") : "";
  var t = tile("地区 · " + rs.length + " 库", meta, bad > 0);
  var same = rs.filter(function (r) { return !r.mismatch && r.cc; }).length;
  var h = el("div", "chero"), v = el("span", "v small", flag(gc.country) + (gc.country_cn || gc.country || "—"));
  h.appendChild(v); if (gc.n) h.appendChild(el("span", "u", same + " / " + gc.n)); t.appendChild(h);
  var rows = el("div", "crows geo"); t.appendChild(rows);
  rs.forEach(function (r) {
    var loc = el("span", "loc", flag(r.cc) + (r.place || r.cn || r.cc || "—"));
    var rr = crow(rows, r.source, loc); if (r.mismatch) rr.classList.add("x");
    rr.title = (r.loc || "") + (r.note ? "\n" + r.note : "");
  });
  if (!(row.q && row.q.mm_installed)) { var n = el("div", "cnote", "MaxMind 未安装"); n.title = "设置环境变量 PROXY_TEST_MAXMIND_ACCOUNT / PROXY_TEST_MAXMIND_KEY 后自动下载"; t.appendChild(n); }
  return t;
}


function speedTile(row) {
  var xs = (row.x || {}).speed;
  if (!xs || xs === "pending" || xs === "queued" || xs.error) {
    var t0 = tile("速度", "约 10 秒", false); t0.classList.add("cempty");
    t0.appendChild(hero("—", "ms 延迟"));
    if (xs === "pending") t0.appendChild(el("div", "cnote busy-dot", "测速中"));
    else if (xs === "queued") t0.appendChild(el("div", "cnote busy-dot", "排队中"));
    else { t0.appendChild(actBtn(xs ? "重测" : "测速", function () { runExtra(row, "speed"); })); if (xs) { var e = el("div", "cnote fail-t", xs.error); e.title = xs.error; t0.appendChild(e); } }
    t0.appendChild(el("div", "chint", "延迟、波动、下载带宽"));
    return t0;
  }
  var hot = xs.grade === "slow" || xs.grade === "fail" || xs.fails > 0;
  var t = tile("速度", linkBtn("重测", function () { runExtra(row, "speed"); }), hot);
  t.appendChild(hero(xs.rtt_med !== undefined ? Math.round(xs.rtt_med) : "—", "ms 延迟"));
  var rows = el("div", "crows"); t.appendChild(rows);
  if (xs.mbps !== undefined) crow(rows, "下载", xs.mbps.toFixed(1) + " Mbps", xs.mbps < 2 ? "x" : null);
  else crow(rows, "下载", "失败", "x").title = xs.dl_error || "";
  if (xs.jitter !== undefined) crow(rows, "波动", "± " + Math.round(xs.jitter) + " ms", xs.jitter > 150 ? "x" : null);
  crow(rows, "成功", (xs.samples || 0) + " / " + ((xs.samples || 0) + (xs.fails || 0)), xs.fails ? "x" : null);
  crow(rows, "协议", (xs.mode || "").toUpperCase());
  t.title = "经代理请求 speed.cloudflare.com 测得;结果和测试台所在网络有关,用于横向比较代理快慢";
  return t;
}

function connCard(row) {
  var d = row.data, card = el("div", "pcard");
  var h = el("div", "pch");
  var id = el("div", "pid", maskLine(row.input)); id.title = maskLine(row.input); h.appendChild(id);
  if (d) h.appendChild(ctag("st " + ((VERDICT_CLS[d.verdict] || "t-fail").replace("t-", "")), VERDICT[d.verdict] || d.verdict));
  else h.appendChild(ctag("st pend busy-dot", "检测中"));
  h.appendChild(protoCell(d));
  var f = el("div", "pfacts"), g = row.geo || {}, ex = (d && d.exit) || {};
  function fact(k, v, cls) { if (!v) return; var s = el("span"); s.appendChild(el("span", "k", k)); s.appendChild(el("span", cls || null, v)); f.appendChild(s); }
  var connected = d && ex.ip;
  if (d) {
    var loc = (g.loc_cn || ex.cn || "");
    fact(connected ? "出口" : "服务器", (flag(g.country) || "") + (loc || "—"));
    if (connected && ex.ip !== hostOf(row.input)) fact("IP", ex.ip, "mono");
    fact("运营商", g.org || g.as_name || ex.org || "");
    if (f.lastChild && f.lastChild.textContent.indexOf("运营商") === 0) { f.lastChild.className = "org"; f.lastChild.title = g.org || g.as_name || ex.org || ""; }
    if (d.auth_source) fact("账密", AUTH_TXT[d.auth_source] || d.auth_source);
    fact("耗时", fmtMs(d.total_ms));
  }
  h.appendChild(f);
  if (d) { var lk = linkBtn(row.open ? "收起" : "连通详情", function () { row.open = !row.open; renderConn(); }); lk.classList.add("pact"); h.appendChild(lk); }
  card.appendChild(h);
  if (d && row.open) card.appendChild(connDetail(row));
  if (!d) { var sk = el("div", "ctiles"); ["欺诈分", "地区", "速度"].forEach(function (n) { var t = tile(n); skel(t, 3); sk.appendChild(t); }); card.appendChild(sk); return card; }
  if (!connected) {
    var w = el("div", "pmsg", d.verdict_text || "代理没连通,查不了 IP 质量"); card.appendChild(w); return card;
  }
  var q = row.q;
  if (!q || q === "pending" || q.error) {
    var tl = el("div", "ctiles");
    ["欺诈分", "地区"].forEach(function (n) {
      var t = tile(n);
      if (q === "pending") skel(t, 3);
      else { t.appendChild(hero("—", "")); t.appendChild(actBtn(q ? "重试" : "查 IP 质量", function () { runQuality(row); }));
             if (q && q.error) t.appendChild(el("div", "cnote fail-t", q.error)); }
      tl.appendChild(t);
    });
    tl.appendChild(speedTile(row)); card.appendChild(tl); return card;
  }
  var tiles = el("div", "ctiles");
  tiles.appendChild(fraudTile(row)); tiles.appendChild(geoTile(row)); tiles.appendChild(speedTile(row));
  card.appendChild(tiles);
  card.appendChild(egressStrip(row));
  card.appendChild(ispStrip(row));
  return card;
}

/* 原生 / 广播判定 + SOCKS5 UDP(思路来自开源 native-isp-proxy-verifier) */
function ispStrip(row) {
  var b = el("div", "segbar egbar"), e = (row.x || {}).isp;
  b.appendChild(el("b", "segname", "原生判定"));
  b.title = "查网段在 RIR(APNIC/ARIN/RIPE…)的登记国家、实际宣告的 BGP ASN、反向解析,判断是原生 IP 还是广播 IP;并真测一次 SOCKS5 UDP 转发";
  if (!e) { b.appendChild(el("span", "sub", "未检测")); var go = linkBtn("检测", function () { runExtra(row, "isp"); }); go.classList.add("segt"); b.appendChild(go); return b; }
  if (e === "queued" || e === "pending") { b.appendChild(el("span", "busy-dot sub", e === "pending" ? "正在查网段登记和 UDP" : "等待中")); return b; }
  if (e.error && !e.reg) {
    var f = el("span", "fail-t", e.error); b.appendChild(f);
    var rt = linkBtn("重测", function () { runExtra(row, "isp"); }); rt.classList.add("segt"); b.appendChild(rt); return b;
  }
  b.classList.add("isp");
  var r = e.reg || {};
  if (r.error) { var f2 = el("span", "fail-t", r.error); b.appendChild(f2); }
  else {
    var cls = { native: "ok", suspect: "warn", broadcast: "warn", hosting: "bad" }[r.verdict] || "grey";
    var txt = r.text || "", ci = txt.indexOf(":");
    var pill = el("span", "pill " + cls, ci > 0 ? txt.slice(0, ci) : txt); pill.title = txt; b.appendChild(pill);
    if (ci > 0) b.appendChild(el("span", "ss", txt.slice(ci + 1).replace("网段登记国家和实际定位一致", "登记国家 = 实际定位")));
    var rd = r.rdap || {}, bg = r.bgp || {};
    var short = function (h) { return String(h || "").replace(/^[A-Z0-9-]+ - /, "").replace(/,? (Inc|LLC|Ltd|Limited|Corp|Corporation|Co|GmbH|S\.?A|B\.?V)\.?$/i, ""); };
    var kvs = [];
    if (rd.rir || rd.cc) kvs.push(["登记", [String(rd.rir || "").replace(/^RIPEstat /, ""), rd.cc].filter(Boolean).join(" · ")]);
    if (bg.asn) kvs.push(["宣告", "AS" + bg.asn + (bg.holder ? " " + short(bg.holder) : "")]);
    if (kvs.length) {
      b.appendChild(el("span", "sep"));
      var tip = [rd.org || rd.netname ? "单位 " + (rd.org || rd.netname) : "", rd.cidr ? "网段 " + rd.cidr : "", bg.holder ? "宣告方 " + bg.holder : "", bg.prefix ? "BGP 前缀 " + bg.prefix : ""].concat(r.notes || []).filter(Boolean).join("\n");
      kvs.forEach(function (kv) { var s_ = el("span", "ikv"); s_.appendChild(el("i", null, kv[0])); s_.appendChild(document.createTextNode(kv[1])); s_.title = tip; b.appendChild(s_); });
    }
  }
  var u = e.udp;
  if (u) {
    b.appendChild(el("span", "sep"));
    var up = el("span", "pill " + (u.status === "ok" ? "ok" : u.status === "rejected" ? "bad" : "grey"),
                "UDP " + (u.status === "ok" ? "支持" : u.status === "rejected" ? "不支持" : "未测成"));
    up.title = u.text || ""; b.appendChild(up);
    if (u.status === "ok") b.appendChild(el("span", "ss", [u.port ? u.port + " 端口" : "", u.rtt_ms ? u.rtt_ms + " ms" : ""].filter(Boolean).join(" · ")));
  }
  var re = linkBtn("重测", function () { runExtra(row, "isp"); }); re.classList.add("segt"); b.appendChild(re);
  return b;
}

/* 出口一致性(思路来自开源 egresslens):各网站看到的出口 IP / 国家是否一致 */
function egressStrip(row) {
  var b = el("div", "segbar egbar"), e = (row.x || {}).egress;
  b.appendChild(el("b", "segname", "出口一致性"));
  b.title = "经这条代理同时访问 10 个 IP 查询站、7 个 AI 服务、6 个常用网站,看它们看到的出口 IP 和国家是否一致";
  if (!e || e === "queued" || e === "pending") {
    b.appendChild(el("span", "busy-dot sub", e ? "正在让 23 个网站看出口 IP" : "等待中"));
    return b;
  }
  if (e.error) { var f = el("span", "fail-t", e.error); b.appendChild(f); b.appendChild(linkBtn("重测", function () { runExtra(row, "egress"); })); return b; }
  var cls = { ok: "ok", rotate: "warn", geo: "warn", mixed: "bad" }[e.verdict] || "grey";
  b.appendChild(el("span", "egv " + cls, e.text));
  if (e.ip_count > 1) {
    var ipl = el("span", "egips");
    Object.keys(e.ips).sort(function (a, c) { return e.ips[c].length - e.ips[a].length; }).forEach(function (ip) {
      var it = el("span", "egip"); it.appendChild(el("b", null, ip)); it.appendChild(el("i", null, e.ips[ip].join(", "))); ipl.appendChild(it);
    });
    b.appendChild(ipl);
  }
  var fails = (e.rows || []).filter(function (r) { return r.error; });
  if (fails.length) { var fs = el("span", "sub", fails.length + " 个没测到"); fs.title = fails.map(function (r) { return r.name + ":" + r.error; }).join("\n"); b.appendChild(fs); }
  var re = linkBtn("重测", function () { runExtra(row, "egress"); }); re.classList.add("segt"); b.appendChild(re);
  return b;
}

function geoLines(row) {
  var d = row.data || {}, g = row.geo || {}, ex = d.exit || {};
  var ip = ex.ip || g.ip || "";
  var cn = g.loc_cn || ex.cn || "", en = g.loc_en || ex.en || "";
  var code = g.country || "";
  var out = [];
  if (ip) out.push(["mono", ip]);
  else if (d.verdict) out.push(["mono", hostOf(row.input)]);
  if (cn) out.push(["", flag(code) + cn]);
  if (!ex.ip && d.verdict && d.verdict !== "full" && d.verdict !== "partial") out.push(["sub", "代理服务器所在地(未连通)"]);
  else if (en) out.push(["sub", en]);
  return out;
}

function connDetail(row) {
  var d = row.data, box = el("div", "pdetail");
  var list = el("ul", "dl");
  function li(k, v, cls) { var x = el("li"); x.appendChild(el("span", "k", k)); x.appendChild(el("span", cls || null, v)); list.appendChild(x); }
  (d.steps || []).forEach(function (s) {
    var x = el("li");
    x.appendChild(el("span", "k", STEP_LABEL[s.key] || s.key));
    x.appendChild(el("span", s.skipped ? "sub" : (s.ok ? "ok-t" : "fail-t"), s.skipped ? "未测试" : (s.ok ? "成功" : "失败")));
    if (s.ms !== undefined && s.ms !== null) x.appendChild(el("span", "sub", fmtMs(s.ms)));
    if (s.info) x.appendChild(el("span", null, s.info));
    if (s.error) x.appendChild(el("span", "fail-t", s.error));
    list.appendChild(x);
  });
  (d.targets || []).forEach(function (t) {
    var x = el("li");
    x.appendChild(el("span", "k", t.url));
    x.appendChild(el("span", t.ok ? "ok-t" : "fail-t", t.ok ? "HTTP " + t.status : "失败"));
    if (t.ms !== undefined && t.ms !== null) x.appendChild(el("span", "sub", fmtMs(t.ms)));
    if (t.error) x.appendChild(el("span", "fail-t", t.error));
    list.appendChild(x);
  });
  if (d.auth_source) li("账密来源", (AUTH_LONG[d.auth_source] || d.auth_source) + (d.proxy ? "(" + d.proxy + ")" : ""));
  var g = row.geo || {};
  if (g.loc_cn || g.loc_en) li("归属地", [g.loc_cn, g.loc_en].filter(Boolean).join(" / "));
  if (g.org || g.as_name) li("运营商", g.org || g.as_name);
  if (g.risk) li("IP 风险", riskText(g.risk) + "(数据来源 ip-api.com,仅供参考)", g.risk.proxy ? "fail-t" : null);
  li("结论", d.verdict_text || VERDICT[d.verdict] || "");
  box.appendChild(list);
  return box;
}

function renderConn() {
  var tb = $("conn-body"); tb.textContent = "";
  if (!CONN.length) tb.appendChild(el("div", "pempty", "还没有结果"));
  CONN.forEach(function (row) { tb.appendChild(connCard(row)); });
  var done = CONN.filter(function (r) { return r.data; }).length;
  var okN = CONN.filter(function (r) { return r.data && (r.data.verdict === "full" || r.data.verdict === "partial"); }).length;
  $("conn-sum").textContent = !CONN.length ? "填好代理后点「开始检测」"
    : (done < CONN.length ? "已完成 " + done + " / " + CONN.length : "共 " + CONN.length + " 条 · 可用 " + okN + " 条");
  $("btn-copy").hidden = !done;
}

function runConn(lines) {
  RUN_GEN++; XQ.speed.list = []; XQ.ipqs.list = []; XQ.egress.list = []; XQ.isp.list = [];
  CONN = lines.map(function (l) { return { input: l, data: null, geo: null, q: null, x: {}, open: false }; });
  renderConn();
  return pool(CONN, 4, function (row) {
    return api("/api/test", { proxy: row.input, timeout: +$("opt-timeout").value || 10, targets: targetsList() })
      .catch(function (e) {
        return { input: row.input, verdict: "fail", verdict_text: "请求失败:" + ((e && e.message) || e), steps: [], targets: [] };
      })
      .then(function (d) {
        row.data = d; renderConn();
        if (d.exit && d.exit.ip) {
          /* 连通了:测速自动排队开始,IP 质量(含归属地)同时查 */
          runExtra(row, "speed"); runExtra(row, "egress"); runExtra(row, "isp");
          return runQuality(row);
        }
        /* 没连通:只查代理服务器本身在哪 */
        var ip = d.verdict !== "bad-input" ? hostOf(row.input) : "";
        if (!ip) return;
        return api("/api/ipinfo", { ip: ip }).then(function (g) { if (!g.error) { row.geo = g; renderConn(); } }, function () {});
      });
  });
}

$("btn-copy").addEventListener("click", function () {
  var rows = [["代理", "状态", "HTTP", "HTTPS", "SOCKS5", "出口IP", "归属地", "运营商", "时区", "IP风险", "欺诈分(Scamalytics)", "多库地区", "账密来源", "总耗时", "说明"].join("\t")];
  CONN.forEach(function (r) {
    var d = r.data; if (!d) return;
    var p = {}; (d.steps || []).forEach(function (s) { p[s.key] = s.ok ? "通" : "不通"; });
    var g = r.geo || {}, e = d.exit || {};
    rows.push([r.input, VERDICT[d.verdict] || d.verdict, p.http || "", p.https || "", p.socks5 || "", e.ip || "",
      [g.loc_cn || e.cn, g.loc_en || e.en].filter(Boolean).join(" "), g.org || e.org || "", g.timezone || "", riskText(g.risk),
      qText(r.q && r.q !== "pending" ? r.q : null)[0], qText(r.q && r.q !== "pending" ? r.q : null)[1],
      d.auth_source || "", fmtMs(d.total_ms), d.verdict_text || ""].join("\t"));
  });
  copyText(rows.join("\n"), $("btn-copy"), "复制结果");
});

function renderMyIp() {
  var tb = $("myip-body"); tb.textContent = "";
  $("myip-panel").hidden = !IPDATA.length;
  IPDATA.forEach(function (g) {
    var tr = el("tr");
    if (g === "pending") { var td = el("td", "sub busy-dot", "查询中…"); tr.appendChild(td); tb.appendChild(tr); return; }
    if (g.error) { tr.appendChild(el("td", "fail-t", g.error)); tb.appendChild(tr); return; }
    var a = el("td", "mono", g.ip || ""); a.style.width = "200px"; tr.appendChild(a);
    tr.appendChild(el("td", null, flag(g.country) + (g.loc_cn || "")));
    tr.appendChild(el("td", "sub", g.loc_en || ""));
    tr.appendChild(el("td", null, g.org || g.as_name || ""));
    tr.appendChild(el("td", "sub", g.timezone || ""));
    tb.appendChild(tr);
  });
}
$("btn-myip").addEventListener("click", function () {
  var b = $("btn-myip"); if (b.disabled) return;
  b.disabled = true; IPDATA = ["pending"]; renderMyIp();
  api("/api/ipinfo", { ip: "" }).catch(function (e) { return { error: e.message }; })
    .then(function (g) { IPDATA = [g]; renderMyIp(); b.disabled = false; });
});

/* ══════════ 网站解锁 ══════════ */
var UL = { sites: null, cache: {}, kinds: [], filter: "全部", drawer: null };
var UL_CONCURRENCY = 9;  /* 每个站点同时走 HTTP 和 SOCKS5,再高会把单条代理打满 */
var UL_ICON = { ok: "✓", no: "✕", warn: "!", fail: "?" };
var REDO_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M20 12a8 8 0 1 1-2.34-5.66"/><path d="M20 4v5h-5"/></svg>';
var COUNTRY_NAME = { US: "美国", GB: "英国", DE: "德国", FR: "法国", JP: "日本", KR: "韩国", SG: "新加坡",
  HK: "香港", TW: "台湾", CN: "中国", IN: "印度", BR: "巴西", CA: "加拿大", AU: "澳大利亚", NL: "荷兰",
  RU: "俄罗斯", ID: "印尼", PH: "菲律宾", VN: "越南", TH: "泰国", MY: "马来西亚", MX: "墨西哥",
  CO: "哥伦比亚", IT: "意大利", ES: "西班牙", TR: "土耳其", AE: "阿联酋", PK: "巴基斯坦", NG: "尼日利亚", BD: "孟加拉国" };

function loadUnlockSites(force) {
  if (UL.sites && !force) return Promise.resolve(UL.sites);
  return getJSON("/api/unlock/sites").then(function (d) {
    UL.sites = d.sites || []; UL.kinds = d.kinds || [];
    return UL.sites;
  });
}
function siteById(id) { return (UL.sites || []).filter(function (s) { return s.id === id; })[0]; }

function curKey() { return $("ul-proxy").value + "|" + $("ul-mode").value; }
function entry(key) {
  if (!UL.cache[key]) {
    var i = key.lastIndexOf("|");
    UL.cache[key] = { proxy: key.slice(0, i), mode: key.slice(i + 1), results: {}, busy: {}, exit: null, exitErr: "" };
  }
  var en = UL.cache[key]; en.busy = en.busy || {};
  return en;
}
function modesFor(mode) { return mode === "auto" ? ["http", "socks5"] : [mode]; }

function syncProxyOptions() {
  var lines = inputLines(), sel = $("ul-proxy"), prev = sel.value;
  var have = Array.prototype.map.call(sel.options, function (o) { return o.value; });
  if (lines.length && lines.join("\n") !== have.join("\n")) {
    sel.textContent = "";
    lines.slice(0, 50).forEach(function (l) { var o = el("option", null, maskLine(l)); o.value = l; sel.appendChild(o); });
    if (prev && lines.indexOf(prev) > -1) sel.value = prev;
  }
}

function renderExit() {
  var box = $("ul-exit"); box.textContent = "";
  if (!$("ul-proxy").value) { box.textContent = "在上方填代理,点「开始解锁测试」。"; return; }
  var en = entry(curKey());
  var a = el("span"); a.appendChild(el("span", "k", "测试代理")); a.appendChild(el("b", null, maskLine(en.proxy))); box.appendChild(a);
  if (en.exitErr) { box.appendChild(el("span", "err", "代理连不上:" + en.exitErr)); return; }
  if (!en.exit) { box.appendChild(el("span", "sub", en.started ? "正在获取出口 IP…" : "这条代理还没测试")); return; }
  var e = en.exit;
  var b = el("span"); b.appendChild(el("span", "k", "出口"));
  b.appendChild(el("span", null, flag(e.country) + [(COUNTRY_NAME[e.country] || e.country || ""), e.city].filter(Boolean).join(" ")));
  box.appendChild(b);
  if (e.org) { var o = el("span"); o.appendChild(el("span", "k", "运营商")); o.appendChild(el("span", null, e.org)); box.appendChild(o); }
  if (en.modes) { var c = el("span"); c.appendChild(el("span", "k", "可用协议")); c.appendChild(el("span", null, en.modes.map(function (m) { return m.toUpperCase(); }).join(" / "))); box.appendChild(c); }
}

function statusOf(r) { return r && r.status ? (r.status === "no" ? "no" : r.status) : ""; }

var INFO_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><path d="M12 7.6v.4"/></svg>';
function renderChips() {
  var box = $("ul-chips"); box.textContent = "";
  var groups = ["全部"];
  (UL.sites || []).forEach(function (s) { if (groups.indexOf(s.group) < 0) groups.push(s.group); });
  groups.forEach(function (g) {
    var c = el("button", "chip" + (UL.filter === g ? " on" : ""), g);
    c.type = "button";
    c.addEventListener("click", function () { UL.filter = g; renderUnlock(); });
    box.appendChild(c);
  });
  var en = $("ul-proxy").value ? entry(curKey()) : null, cnt = { ok: 0, warn: 0, no: 0, fail: 0 };
  if (en) Object.keys(en.results).forEach(function (k) { var st = statusOf(en.results[k]); if (cnt[st] !== undefined) cnt[st]++; });
  var sum = $("ul-sum"); sum.textContent = "";
  [["ok", "t-ok", "支持"], ["warn", "t-warn", "需验证"], ["no", "t-bad", "不支持"], ["fail", "t-fail", "失败"]].forEach(function (x) {
    var b = el("button", "tag " + x[1], x[2] + " " + cnt[x[0]]); b.type = "button";
    b.disabled = !cnt[x[0]];
    b.title = cnt[x[0]] ? "定位到" + x[2] + "的网站" : "";
    b.addEventListener("click", function () { locateStatus(x[0]); });
    sum.appendChild(b);
  });
  sum.appendChild(el("span", "sep"));
  var hp = el("button", "info-btn"); hp.type = "button"; hp.innerHTML = INFO_SVG; hp.appendChild(document.createTextNode("结果说明"));
  hp.addEventListener("click", showHelp);
  sum.appendChild(hp);
}

/* 点状态数字:切到「全部」,滚到第一个该状态的网站,并让同状态的卡片闪一下 */
function locateStatus(st) {
  if (UL.filter !== "全部") { UL.filter = "全部"; renderUnlock(); }
  var cards = Array.prototype.slice.call(document.querySelectorAll("#ul-grid .card.s-" + st));
  if (!cards.length) return;
  cards[0].scrollIntoView({ behavior: "smooth", block: "start" });
  cards.forEach(function (c) { c.classList.remove("hl"); void c.offsetWidth; c.classList.add("hl"); });
}

function card(s, en) {
  var r = en ? en.results[s.id] : null, busy = en && en.busy[s.id];
  var st = busy ? "busy" : statusOf(r);
  var c = el("div", "card" + (st ? " s-" + st : ""));
  c.dataset.site = s.id;
  var top = el("div", "c-top");
  top.appendChild(el("span", "fav", (s.name || "?").charAt(0).toUpperCase()));
  var nm = el("div", "c-ttl");
  nm.appendChild(el("div", "c-name", s.name));
  var grp = el("div", "c-grp");
  grp.appendChild(el("span", null, s.custom ? "手动添加 · " + (s.added_by || "") : s.group));
  nm.appendChild(grp);
  top.appendChild(nm);
  var redo = el("button", "redo"); redo.type = "button"; redo.title = "重新测试"; redo.innerHTML = REDO_SVG;
  redo.disabled = !!busy || !$("ul-proxy").value;
  redo.addEventListener("click", function () { runSite(curKey(), s.id); });
  top.appendChild(redo);
  c.appendChild(top);

  var mid = el("div", "c-mid");
  var exitCC = en && en.exit && en.exit.country;
  if (busy) mid.appendChild(el("span", "tag t-pend busy-dot", "测试中"));
  else if (!r) mid.appendChild(el("span", "tag t-g", "未测试"));
  else {
    mid.appendChild(el("span", "tag t-" + (st === "no" ? "bad" : st), (UL_ICON[r.status] || "?") + " " + (r.label || "")));
    /* 只有网站识别的地区和出口 IP 国家不一样时才标出来(一样就不重复显示) */
    var rg = normRegion(r.region);
    if (rg && exitCC && rg !== exitCC) { var t = el("span", "tag t-p", "网站识别:" + rg); t.title = "网站认为你在 " + rg + ",出口 IP 在 " + exitCC; mid.appendChild(t); }
  }
  c.appendChild(mid);
  var why = r ? (r.detail || "") : "";
  if (r && r.status === "ok") why = okText(r);
  c.appendChild(el("div", "c-why", why));
  var foot = el("div", "c-foot");
  foot.appendChild(el("span", null, r && !busy ? fmtMs(r.ms) + (r.at ? " · " + r.at.slice(11, 16) : "") : ""));
  /* 成功的不显示「原因与办法」;手动添加的网站(要能删除)才留「详情」 */
  var linkTxt = !r ? (s.custom ? "详情 ›" : "")
              : r.status === "ok" ? (s.custom ? "详情 ›" : "")
              : "原因与办法 ›";
  if (linkTxt) {
    var more = el("button", "link", linkTxt); more.type = "button";
    more.addEventListener("click", function () { openDrawer(s.id); });
    foot.appendChild(more);
  }
  c.appendChild(foot);
  return c;
}
var REGION_ALIAS = { USA: "US", UK: "GB" };
function normRegion(x) { x = String(x || "").toUpperCase(); return REGION_ALIAS[x] || x; }
function okText(r) {
  var d = r.detail || "正常打开";
  if (/^按出口地区判断/.test(d)) return "出口地区在服务范围内" + (r.region ? "(" + normRegion(r.region) + ")" : "");
  return d.replace(/^正常打开\(HTTP 200\)$/, "正常打开");
}

function renderUnlock() {
  if (!UL.sites) return;
  renderExit(); renderChips();
  var grid = $("ul-grid"); grid.textContent = "";
  var en = $("ul-proxy").value ? entry(curKey()) : null;
  UL.sites.forEach(function (s) {
    if (UL.filter !== "全部" && s.group !== UL.filter) return;
    grid.appendChild(card(s, en));
  });
  if (!grid.childNodes.length) grid.appendChild(el("div", "empty", "没有网站"));
  if (UL.drawer) openDrawer(UL.drawer, true);
}

/* 详情抽屉 */
function closeDrawer() { UL.drawer = null; $("drawer").hidden = true; }
function openDrawer(id, keep) {
  var s = siteById(id); if (!s) return closeDrawer();
  UL.drawer = id;
  var en = $("ul-proxy").value ? entry(curKey()) : null, r = en ? en.results[id] : null;
  var d = $("drawer"); d.textContent = ""; d.hidden = false;
  var x = el("button", "x", "×"); x.type = "button"; x.title = "关闭"; x.addEventListener("click", closeDrawer); d.appendChild(x);
  var h = el("h3"); h.appendChild(el("span", "fav", s.name.charAt(0).toUpperCase())); h.appendChild(document.createTextNode(s.name));
  if (r) h.appendChild(el("span", "tag t-" + (r.status === "no" ? "bad" : r.status), r.label || ""));
  d.appendChild(h);
  d.appendChild(el("div", "sub", r ? "代理 " + maskLine(en.proxy) + (r.at ? " · " + r.at : "") + (r.ms ? " · " + fmtMs(r.ms) : "")
                                  : (s.custom ? "手动添加 · " + (s.added_by || "") + " · " : s.group + " · ") + "还没测试"));
  function sec(title, text, cls) {
    if (!text) return;
    var w = el("div", "dsec"); w.appendChild(el("h4", null, title)); w.appendChild(el("div", "dbox" + (cls ? " " + cls : ""), text)); d.appendChild(w);
  }
  if (r) {
    var kv = el("div", "kv");
    function kvRow(k, v) { if (!v) return; kv.appendChild(el("span", "k", k)); kv.appendChild(el("span", null, v)); }
    kvRow("出口 IP 国家", en.exit && en.exit.country ? flag(en.exit.country) + (COUNTRY_NAME[en.exit.country] || en.exit.country) : "");
    kvRow("网站识别地区", r.region ? normRegion(r.region) : "这个网站不返回地区信息");
    if (r.via)
      kvRow("本次协议", r.via.toUpperCase() + (en.mode === "auto" ? "(自动模式:两种协议同时测,用先返回结果的那个)" : ""));
    d.appendChild(kv);
    sec(r.status === "ok" ? "结果" : "原因", r.status === "ok" ? okText(r) : (r.detail || ""));
    sec("办法", r.advice, "adv");
    sec("技术细节", r.tech, "tech");
  }
  var act = el("div", "dact");
  if ($("ul-proxy").value) {
    var b = el("button", "btn sec sm", "重新测试"); b.type = "button";
    b.disabled = !!(en && en.busy[id]);
    b.addEventListener("click", function () { runSite(curKey(), id); });
    act.appendChild(b);
  }
  if (s.custom && ME.user && (ME.user.is_admin || ME.user.username === s.added_by)) {
    var del = el("button", "btn sm", "从常用网站删除"); del.type = "button";
    del.style.background = "var(--badbg)"; del.style.color = "var(--bad)";
    del.addEventListener("click", function () { deleteSite(s); });
    act.appendChild(del);
  }
  if (act.childNodes.length) d.appendChild(act);
}

function runSite(key, id) {
  var en = entry(key);
  en.busy[id] = true;
  if (key === curKey()) renderUnlock();
  return api("/api/unlock/site", { proxy: en.proxy, modes: modesFor(en.mode), site: id, timeout: +$("opt-timeout").value || 10 })
    .catch(function (e) {
      var m = (e && e.message) || String(e), i = m.indexOf("办法:");
      return { site: id, status: "fail", label: "没拿到结果", detail: i > 0 ? m.slice(0, i).replace(/。$/, "") : m, advice: i > 0 ? m.slice(i + 3) : "" };
    })
    .then(function (r) {
      delete en.busy[id];
      en.results[id] = r;
      if (key === curKey()) renderUnlock();
    });
}

function runUnlockAll(key) {
  var en = entry(key);
  en.results = {}; en.busy = {}; en.exit = null; en.exitErr = ""; en.started = true;
  renderUnlock();
  var prep = api("/api/unlock/prepare", { proxy: en.proxy, mode: en.mode }).then(function (d) {
    if (d.ok) { en.exit = d.exit; en.modes = d.modes; } else en.exitErr = d.error || "未知错误";
  }, function (e) { en.exitErr = (e && e.message) || String(e); }).then(function () { if (key === curKey()) renderExit(); });
  return loadUnlockSites().then(function (sites) {
    return Promise.all([prep, pool(sites, UL_CONCURRENCY, function (s) { return runSite(key, s.id); })]);
  });
}

function runUnlockButton() {
  var btn = $("ul-run");
  if (!$("ul-proxy").value || btn.disabled) return Promise.resolve();
  btn.disabled = true; btn.textContent = "测试中";
  return runUnlockAll(curKey()).catch(function () {}).then(function () {
    btn.disabled = false; btn.textContent = "重新测试";
  });
}
$("ul-run").addEventListener("click", function () { runUnlockButton().then(function () { saveHistory(); }); });
$("ul-proxy").addEventListener("change", function () { closeDrawer(); renderUnlock(); });
$("ul-mode").addEventListener("change", function () { closeDrawer(); renderUnlock(); });

function showHelp() {
  var box = el("div");
  function section(title, rows) {
    var w = el("div", "hsec"); w.appendChild(el("h4", null, title));
    var list = el("div", "hlist");
    rows.forEach(function (r) {
      var row = el("div", "hrow");
      row.appendChild(el("span", "tag " + r[0], r[1]));
      var d = el("div"); d.appendChild(el("div", "d", r[2]));
      if (r[3]) { var a = el("div", "a"); a.appendChild(el("b", null, "建议")); a.appendChild(document.createTextNode(r[3])); d.appendChild(a); }
      row.appendChild(d); list.appendChild(row);
    });
    w.appendChild(list); box.appendChild(w);
  }
  section("测试结果", [
    ["t-ok", "✓ 支持", "网站能正常打开。能识别地区的网站,地区也在服务范围内。", ""],
    ["t-warn", "! 需验证", "网站能连上,但风控要求这个 IP 先过人机验证(验证码 / Cloudflare)。客户用浏览器时会弹验证,用脚本或自动化会被卡住。", "换更干净的 IP,可以少弹或不弹验证。"],
    ["t-bad", "✕ 不支持", "网站认出了这个出口 IP 并拒绝访问:IP 被拉黑、被识别为代理 / 机房 IP,或该国家不在服务范围内。HTTP 和 SOCKS5 用的是同一个出口 IP,结果一样。", "换一个 IP 或换一个国家再测。"],
    ["t-fail", "? 失败", "没能拿到网站的响应,一般是代理本身连不上或超时,和网站是否支持无关。", "先到「代理检测」确认代理可用,再重测。"]
  ]);
  var reasons = UL.kinds.map(function (k) { return ["t-g", k.label, k.reason.replace("{t}", "N"), k.advice]; });
  reasons.push(["t-g", "没拿到结果", "测试台服务器这次没把结果传回来:同时测的请求太多、服务器正在重启,或网络抖动。和被测的代理、网站无关。", "重测一次;一直这样请联系管理员。"]);
  section("失败原因", reasons);
  section("标签含义", [
    ["t-p", "网站识别:XX", "网站认定的访问地区和出口 IP 的国家不一样时才显示。一样就不重复显示。只有 Claude、ChatGPT、Gemini、YouTube、X、Netflix 等少数网站会返回地区信息。", ""]
  ]);
  openModal("结果说明", box);
}

/* ── 常用网站:从「指定网站」加入 / 删除(所有人共享) ── */
function reloadSites() { return loadUnlockSites(true).then(renderUnlock); }
$("btn-addsite").addEventListener("click", function () {
  var urls = targetsList();
  if (!urls.length) { $("opt-targets").focus(); alert("先在「指定网站」里填网址(一行一个),再点加入。"); return; }
  var btn = $("btn-addsite"); btn.disabled = true;
  var msgs = [];
  pool(urls, 1, function (u) {
    return api("/api/sites/add", { url: u }).then(function () { msgs.push("✓ " + u); }, function (e) { msgs.push("✗ " + u + ":" + e.message); });
  }).then(function () {
    btn.disabled = false;
    reloadSites();
    alert("加入网站解锁常用网站:\n" + msgs.join("\n") + "\n\n所有人登录后都能看到。到「网站解锁」里点卡片的刷新按钮就能测。");
  });
});
function deleteSite(s) {
  if (!confirm("从常用网站里删掉「" + s.name + "」?所有人都会看不到它。")) return;
  api("/api/sites/delete", { id: s.id }).then(function () { closeDrawer(); reloadSites(); }, function (e) { alert(e.message); });
}

/* ── 开始按钮:按当前页面跑对应的测试 ── */
$("btn-test").addEventListener("click", function () {
  var btn = $("btn-test");
  if (btn.disabled) return;
  var lines = inputLines();
  if (!lines.length) { $("proxy-input").focus(); return; }
  btn.disabled = true; btn.textContent = TAB === "conn" ? "检测中" : "测试中";
  HIST.id = null;
  var job;
  if (TAB === "conn") job = runConn(lines);
  else job = loadUnlockSites().then(function () { syncProxyOptions(); closeDrawer(); return runUnlockButton(); });
  job.catch(function () {}).then(function () {
    btn.disabled = false; btn.textContent = TITLES[TAB][2];
    saveHistory();
  });
});

/* ── 历史记录(每人一份,多台设备同步) ── */
var HIST = { id: null };
var ME = { user: null, team: false, ipqs: false };

function cleanX(x) {
  var o = {}; Object.keys(x || {}).forEach(function (k) { if (x[k] !== "pending" && x[k] !== "queued") o[k] = x[k]; }); return o;
}
function snapshot() {
  var unlock = {};
  Object.keys(UL.cache).forEach(function (k) {
    var en = UL.cache[k], res = {};
    Object.keys(en.results).forEach(function (sid) {
      var r = Object.assign({}, en.results[sid]);
      res[sid] = r;
    });
    unlock[k] = { proxy: en.proxy, mode: en.mode, results: res, exit: en.exit, modes: en.modes, exitErr: en.exitErr };
  });
  return { v: 2, tab: TAB, input: $("proxy-input").value, targets: $("opt-targets").value,
           conn: CONN.filter(function (r) { return r.data; }).map(function (r) { return { input: r.input, data: r.data, geo: r.geo, q: r.q === "pending" ? null : r.q, x: cleanX(r.x) }; }),
           unlock: unlock,
           unlockOptions: Array.prototype.map.call($("ul-proxy").options, function (o) { return o.value; }),
           unlockCur: $("ul-proxy").value, unlockMode: $("ul-mode").value };
}

function saveHistory() {
  var d = snapshot();
  var lines = d.input.split("\n").map(function (s) { return s.trim(); }).filter(Boolean);
  if (!lines.length) return;
  var okN = d.conn.filter(function (x) { return x.data.verdict === "full" || x.data.verdict === "partial"; }).length;
  var en = UL.cache[d.unlockCur + "|" + d.unlockMode];
  var parts = [];
  if (d.conn.length) parts.push("代理检测 " + okN + "/" + d.conn.length + " 可用");
  if (en && Object.keys(en.results).length) {
    var rs = Object.keys(en.results).map(function (k) { return en.results[k]; });
    parts.push("网站解锁 " + rs.filter(function (r) { return r.status === "ok"; }).length + "/" + rs.length + " 支持");
  }
  if (!parts.length) return;
  var title = maskLine(lines[0]) + (lines.length > 1 ? " 等 " + lines.length + " 条" : "");
  var body = { title: title, summary: parts.join(" · "), data: d };
  if (HIST.id) { body.id = HIST.id; api("/api/history/update", body).catch(function () {}); }
  else if (HIST.saving) HIST.again = true;  /* 第一次保存还没返回编号:等它回来再更新,免得存成两条 */
  else {
    HIST.saving = true;
    api("/api/history/save", body).then(function (r) { HIST.id = r.id; }).catch(function () {})
      .then(function () { HIST.saving = false; if (HIST.again) { HIST.again = false; saveHistory(); } });
  }
}

function restoreHistory(h) {
  var d = h.data || {};
  HIST.id = h.id;
  $("proxy-input").value = d.input || "";
  $("opt-targets").value = d.targets || "";
  if (d.v === 2) {
    CONN = (d.conn || []).map(function (r) { return { input: r.input, data: r.data, geo: r.geo, q: r.q || null, x: r.x || {}, open: false }; });
    /* 旧记录里综合评分是报错:有出口 IP 的经代理重查一次,并更新这条记录 */
    var reQ = CONN.filter(function (r) { return r.q && r.q.onems && r.q.onems.error && qIp(r); });
    if (reQ.length) Promise.all(reQ.map(runQuality)).then(saveHistory);
  } else {
    /* 旧版记录:连通性和归属地分开存的 */
    var ips = {}; (d.ip || []).forEach(function (g) { if (g && g.ip) ips[g.ip] = g; });
    CONN = (d.proxy || []).map(function (r) {
      var ip = (r.exit && r.exit.ip) || hostOf(r.input || "");
      return { input: r.input || "", data: r, geo: ips[ip] || null, open: false };
    });
  }
  renderConn();
  UL.cache = {};
  Object.keys(d.unlock || {}).forEach(function (k) { UL.cache[k] = Object.assign({ started: true, busy: {} }, d.unlock[k]); });
  var sel = $("ul-proxy"); sel.textContent = "";
  (d.unlockOptions || []).forEach(function (l) { var o = el("option", null, maskLine(l)); o.value = l; sel.appendChild(o); });
  if (d.unlockCur) sel.value = d.unlockCur;
  $("ul-mode").value = d.unlockMode || "auto";
  closeDrawer();
  loadUnlockSites().then(function () { renderUnlock(); });
  if (d.v === 2 && d.tab) showTab(d.tab);
}

function openModal(title, node) {
  $("modal-title").textContent = title;
  var b = $("modal-body"); b.textContent = ""; b.appendChild(node);
  $("modal").hidden = false;
}
function closeModal() { $("modal").hidden = true; }
$("modal-close").addEventListener("click", closeModal);
$("modal").addEventListener("click", function (e) { if (e.target === $("modal")) closeModal(); });
document.addEventListener("keydown", function (e) { if (e.key === "Escape") { closeModal(); closeDrawer(); } });

function fmtTime(ts) {
  var d = new Date(ts * 1000), p = function (n) { return (n < 10 ? "0" : "") + n; };
  return (d.getMonth() + 1) + "-" + p(d.getDate()) + " " + p(d.getHours()) + ":" + p(d.getMinutes());
}

$("btn-history").addEventListener("click", function () {
  getJSON("/api/history").then(function (d) {
    var wrap = el("div");
    if (!(d.items || []).length) {
      wrap.appendChild(el("div", "msg", "还没有记录。每次测试后会自动保存,换电脑登录也能看到。"));
    } else {
      var t = el("table", "mtable");
      var hr = el("tr"); ["时间", "测试内容", "结果", ""].forEach(function (x) { hr.appendChild(el("th", null, x)); }); t.appendChild(hr);
      d.items.forEach(function (it) {
        var tr = el("tr", "hist-item");
        tr.appendChild(el("td", null, fmtTime(it.created_at)));
        tr.appendChild(el("td", null, it.title));
        tr.appendChild(el("td", null, it.summary));
        var td = el("td"), del = el("button", "link", "删除"); del.type = "button";
        del.addEventListener("click", function (ev) {
          ev.stopPropagation();
          api("/api/history/delete", { id: it.id }).then(function () { tr.remove(); });
        });
        td.appendChild(del); tr.appendChild(td);
        tr.addEventListener("click", function () {
          getJSON("/api/history/get?id=" + it.id).then(function (h) { restoreHistory(h); closeModal(); });
        });
        t.appendChild(tr);
      });
      wrap.appendChild(t);
    }
    openModal("历史记录(点一行恢复当时的结果)", wrap);
  });
});

/* ── 账号:改密码 / 退出 / 管理 ── */
function formRow(fields, btnText, onSubmit) {
  var f = el("div", "mform"), inputs = {};
  fields.forEach(function (x) {
    var i;
    if (x.type === "select") {
      i = el("select");
      x.options.forEach(function (o) { var op = el("option", null, o[1]); op.value = o[0]; i.appendChild(op); });
    } else { i = el("input"); i.type = x.type || "text"; i.placeholder = x.ph; if (x.value) i.value = x.value; }
    inputs[x.name] = i; f.appendChild(i);
  });
  var b = el("button", "btn sec sm", btnText); b.type = "button"; f.appendChild(b);
  var msg = el("div", "msg");
  b.addEventListener("click", function () {
    var v = {}; Object.keys(inputs).forEach(function (k) { v[k] = inputs[k].value; });
    b.disabled = true; msg.className = "msg"; msg.textContent = "";
    Promise.resolve().then(function () { return onSubmit(v, msg); })
      .catch(function (e) { msg.className = "msg err"; msg.textContent = e.message; })
      .then(function () { b.disabled = false; });
  });
  var w = el("div"); w.appendChild(f); w.appendChild(msg);
  return w;
}

$("btn-passwd").addEventListener("click", function () {
  openModal("修改密码", formRow([{ name: "old", type: "password", ph: "原密码" },
                                { name: "new", type: "password", ph: "新密码(至少 8 位)" }],
    "确认修改", function (v, msg) {
      return api("/api/me/password", v).then(function () {
        msg.className = "msg ok"; msg.textContent = "已修改,请重新登录。";
        setTimeout(function () { location.reload(); }, 1200);
      });
    }));
});
$("btn-logout").addEventListener("click", function () { api("/api/logout", {}).then(function () { location.reload(); }); });

function adminPanel() {
  var wrap = el("div");
  wrap.appendChild(el("h3", null, "账号"));
  var list = el("div"); wrap.appendChild(list);
  function loadUsers() {
    getJSON("/api/admin/users").then(function (d) {
      list.textContent = "";
      var t = el("table", "mtable");
      var hr = el("tr"); ["用户名", "角色", "最近登录", ""].forEach(function (x) { hr.appendChild(el("th", null, x)); }); t.appendChild(hr);
      (d.users || []).forEach(function (u) {
        var tr = el("tr");
        tr.appendChild(el("td", null, u.username));
        tr.appendChild(el("td", null, u.is_admin ? "管理员" : "成员"));
        tr.appendChild(el("td", null, u.last_login ? fmtTime(u.last_login) : "从未登录"));
        var td = el("td");
        var rp = el("button", "link", "重置密码"); rp.type = "button";
        rp.addEventListener("click", function () {
          var pw = prompt("给 " + u.username + " 设置新密码(至少 8 位):");
          if (pw) api("/api/admin/users/password", { id: u.id, password: pw })
            .then(function () { alert("已重置,对方需要用新密码重新登录。"); }, function (e) { alert(e.message); });
        });
        td.appendChild(rp);
        if (!ME.user || u.id !== ME.user.id) {
          var dl = el("button", "link", "删除"); dl.type = "button"; dl.style.marginLeft = "12px";
          dl.addEventListener("click", function () {
            if (confirm("删除账号 " + u.username + "?他的测试记录也会删掉。"))
              api("/api/admin/users/delete", { id: u.id }).then(loadUsers, function (e) { alert(e.message); });
          });
          td.appendChild(dl);
        }
        tr.appendChild(td); t.appendChild(tr);
      });
      list.appendChild(t);
    });
  }
  loadUsers();
  wrap.appendChild(formRow([{ name: "username", ph: "新用户名" },
                            { name: "password", type: "password", ph: "初始密码(至少 8 位)" },
                            { name: "is_admin", type: "select", options: [["", "成员"], ["1", "管理员"]] }],
    "开账号", function (v, msg) {
      return api("/api/admin/users/create", { username: v.username, password: v.password, is_admin: !!v.is_admin })
        .then(function () {
          msg.className = "msg ok"; msg.textContent = "已创建。把用户名和初始密码发给对方,让他登录后自己改密码。";
          loadUsers();
        });
    }));
  if (ME.team) wrap.appendChild(apiKeyBox());
  return wrap;
}
/* 管理 · API 密钥:同事把测试台接进自己的 AI / 程序 */
function apiKeyBox() {
  var box = el("div");
  box.appendChild(el("h3", null, "API 密钥(接进 AI / 程序)"));
  var base = location.origin;
  box.appendChild(el("div", "msg", "给同事生成密钥后,AI 工具里添加 MCP 地址 " + base + "/mcp,请求头 Authorization: Bearer <密钥>;"
    + "写程序用 " + base + "/api/v1/...(接口说明见 README)。"));
  var newKey = el("div"); box.appendChild(newKey);
  var list = el("div"); box.appendChild(list);
  function kdlg(build) {
    var m = el("div", "kdlg"), bx = el("div", "kdlg-box"); m.appendChild(bx);
    function close() { m.remove(); }
    build(bx, close); document.body.appendChild(m); return close;
  }
  function guide(key) {
    return "代理检测接口密钥(请自己保存好,不要公开):\n" + key +
      "\n\nMCP 地址:" + base + "/mcp\n请求头:Authorization: Bearer " + key +
      "\n\nClaude Code 里运行一次即可接入:\nclaude mcp add --transport http proxy-checker " + base +
      "/mcp --header \"Authorization: Bearer " + key + "\"";
  }
  box.appendChild(formRow([{ name: "name", ph: "密钥名称,比如:客服 AI、Nico" }], "生成密钥", function (v, msg) {
    return api("/api/admin/apikeys", { action: "create", name: v.name }).then(function (r) {
      draw(r);
      kdlg(function (bx, close) {
        var h = el("h4"); h.appendChild(el("span", "kok", "✓")); h.appendChild(document.createTextNode("已给「" + v.name + "」生成密钥")); bx.appendChild(h);
        bx.appendChild(el("div", "kdlg-warn", "完整密钥只显示这一次,关掉窗口后就看不到了。请先复制发给对方。"));
        var kr = el("div", "kdlg-key"); kr.appendChild(el("span", null, r.key));
        var cb = el("button", "btn sec sm", "复制"); cb.type = "button"; cb.addEventListener("click", function () { copyText(r.key, cb, "复制"); });
        kr.appendChild(cb); bx.appendChild(kr);
        bx.appendChild(el("div", "kdlg-sm", "也可以点「复制接入说明」:密钥 + MCP 地址 + Claude Code 接入命令一起复制,直接粘贴到钉钉。"));
        var f = el("div", "kdlg-foot");
        var gb = el("button", "btn sec sm", "复制接入说明"); gb.type = "button"; gb.addEventListener("click", function () { copyText(guide(r.key), gb, "复制接入说明"); });
        var ok = el("button", "btn pri sm", "我已复制,关闭"); ok.type = "button"; ok.addEventListener("click", close);
        f.appendChild(gb); f.appendChild(ok); bx.appendChild(f);
      });
    });
  }));
  function draw(r) {
    list.textContent = "";
    var t = el("table", "mtable"), hd = el("tr");
    ["名称", "开头", "创建", "最近使用", "调用次数", ""].forEach(function (x) { hd.appendChild(el("th", null, x)); });
    t.appendChild(hd);
    (r.keys || []).forEach(function (k) {
      var tr = el("tr", k.disabled ? "koff" : null);
      [k.name + (k.disabled ? "(已停用)" : ""), k.prefix + "…", (k.created_at || "").slice(0, 16) + " · " + (k.created_by || ""), (k.last_used || "—").slice(0, 16), String(k.calls)]
        .forEach(function (x) { tr.appendChild(el("td", null, x)); });
      var td = el("td");
      td.appendChild(linkBtn(k.disabled ? "启用" : "停用", function () {
        api("/api/admin/apikeys", { action: k.disabled ? "enable" : "disable", id: k.id }).then(draw);
      }));
      var del = linkBtn("删除", function () {
        var nm = k.name + (k.disabled ? "(已停用)" : "");
        kdlg(function (bx, close) {
          bx.appendChild(el("h4", null, "删除「" + nm + "」这把密钥?"));
          var m1 = el("div", "kdlg-msg", "删除后这把密钥立刻不能用,也不能恢复。它以前的调用记录会保留。");
          m1.appendChild(el("br")); m1.appendChild(document.createTextNode("只想暂时不让用,点「停用」就行,之后还能再启用。")); bx.appendChild(m1);
          var f = el("div", "kdlg-foot");
          var cn = el("button", "btn sec sm", "取消"); cn.type = "button"; cn.addEventListener("click", close);
          var dl = el("button", "btn red sm", "删除"); dl.type = "button";
          dl.addEventListener("click", function () { dl.disabled = true; api("/api/admin/apikeys", { action: "delete", id: k.id }).then(function (x) { close(); draw(x); }, function (e) { dl.disabled = false; alert((e && e.message) || e); }); });
          f.appendChild(cn); f.appendChild(dl); bx.appendChild(f);
        });
      });
      del.classList.add("kdel"); td.appendChild(del);
      tr.appendChild(td); t.appendChild(tr);
    });
    if (!(r.keys || []).length) list.appendChild(el("div", "msg", "还没有密钥"));
    else list.appendChild(t);
    if ((r.log || []).length) {
      list.appendChild(el("h3", null, "最近调用"));
      var lt = el("table", "mtable"), lh = el("tr");
      ["时间", "密钥", "接口", "测了什么", "耗时", "结果"].forEach(function (x) { lh.appendChild(el("th", null, x)); });
      lt.appendChild(lh);
      r.log.slice(0, 50).forEach(function (g) {
        var tr = el("tr");
        [(g.at || "").slice(5, 16), g.name || "", g.endpoint, g.target || "", (g.ms / 1000).toFixed(1) + "s", g.ok ? "成功" : "失败"]
          .forEach(function (x) { tr.appendChild(el("td", null, x)); });
        lt.appendChild(tr);
      });
      list.appendChild(lt);
    }
  }
  api("/api/admin/apikeys", {}).then(draw, function () {});
  return box;
}
$("btn-admin").addEventListener("click", function () { openModal("管理", adminPanel()); });

/* ── 启动 ── */
showTab("conn");
loadUnlockSites();
getJSON("/api/me").then(function (d) {
  ME = d;
  if (d.team) {
    $("me-box").hidden = false;
    $("me-name").textContent = d.user.username;
    $("me-av").textContent = (d.user.username || "?").charAt(0).toUpperCase();
    $("btn-passwd").hidden = false; $("btn-logout").hidden = false;
  }
  $("btn-admin").hidden = !d.user.is_admin;
  /* 登录后自动恢复最近一次的结果(换设备也一样) */
  getJSON("/api/history").then(function (h) {
    var it = (h.items || [])[0];
    if (it && !$("proxy-input").value.trim())
      getJSON("/api/history/get?id=" + it.id).then(restoreHistory);
  });
});

/* 心跳:独立窗口模式下,窗口关闭后服务器自动退出。放进 Web Worker,避免窗口最小化时被节流导致误杀 */
(function () {
  function ping() { fetch("/api/ping").catch(function () {}); }
  var started = false;
  try {
    var src = "var u=" + JSON.stringify(location.origin + "/api/ping") +
              ";setInterval(function(){fetch(u).catch(function(){})},3000);";
    new Worker(URL.createObjectURL(new Blob([src], { type: "text/javascript" })));
    started = true;
  } catch (e) {}
  if (!started) setInterval(ping, 3000);
  document.addEventListener("visibilitychange", ping);
  ping();
})();
})();
</script>
<script>
/* 代理测试台 · 动态背景(字符场):
   页面两侧和底部铺一层很淡的紫色小字符(0 1 : · +),越靠中间越淡、中间留白;
   字符随机闪烁换字,另有一道很淡的亮带从上往下慢慢扫过。
   不挡点击;系统开了「减少动态效果」时只画静态的一帧;标签页在后台时暂停。 */
(function () {
  if (document.getElementById("bgfx")) return;
  var cv = document.createElement("canvas"); cv.id = "bgfx";
  cv.style.cssText = "position:fixed;inset:0;width:100vw;height:100vh;z-index:-1;pointer-events:none";
  document.body.prepend(cv);
  var g = cv.getContext("2d"), dpr = Math.min(2, window.devicePixelRatio || 1);
  var CH = ["0", "1", ":", "·", "+", "0", "1", "·"], STEP = 16, cells = [], W = 0, H = 0;
  var still = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
  function weight(x, y) {               /* 两侧和底部浓,中间留白 */
    var cx = Math.abs(x / W - 0.5) * 2;          /* 0 中间 → 1 两边 */
    var side = Math.max(0, (cx - 0.55) / 0.45);  /* 中间 55% 宽度内为 0 */
    var bottom = Math.max(0, (y / H - 0.7) / 0.3) * 0.6;
    return Math.min(1, Math.pow(Math.max(side, bottom), 1.4));
  }
  function build() {
    W = innerWidth; H = innerHeight;
    cv.width = W * dpr; cv.height = H * dpr; g.setTransform(dpr, 0, 0, dpr, 0, 0);
    cells = [];
    for (var y = STEP / 2; y < H; y += STEP) for (var x = STEP / 2; x < W; x += STEP) {
      var w = weight(x, y); if (w <= 0.02 || Math.random() > 0.25 + w * 0.6) continue;
      cells.push({ x: x, y: y, w: w, c: CH[(Math.random() * CH.length) | 0], a: Math.random(), t: Math.random() * 4000 });
    }
  }
  function draw(now) {
    g.clearRect(0, 0, W, H);
    g.font = "11px 'SF Mono', ui-monospace, Menlo, monospace"; g.textAlign = "center"; g.textBaseline = "middle";
    var band = ((now / 9000) % 1.4 - 0.2) * H;   /* 慢慢往下扫的亮带 */
    for (var i = 0; i < cells.length; i++) {
      var p = cells[i];
      if (!still && now > p.t) { p.c = CH[(Math.random() * CH.length) | 0]; p.a = Math.random(); p.t = now + 600 + Math.random() * 3500; }
      var boost = still ? 0 : Math.max(0, 1 - Math.abs(p.y - band) / 120) * 0.5;
      var alpha = p.w * (0.12 + p.a * 0.28 + boost);
      g.fillStyle = "rgba(108,72,220," + alpha.toFixed(3) + ")";
      g.fillText(p.c, p.x, p.y);
    }
  }
  var raf = 0, last = 0;
  function loop(now) { if (now - last > 66) { draw(now); last = now; } raf = requestAnimationFrame(loop); }
  build(); draw(performance.now());
  if (!still) raf = requestAnimationFrame(loop);
  addEventListener("resize", function () { build(); draw(performance.now()); });
  document.addEventListener("visibilitychange", function () {
    if (still) return;
    if (document.hidden) cancelAnimationFrame(raf); else raf = requestAnimationFrame(loop);
  });
})();

</script>
</body>
</html>
'''
LOGIN_HTML = r"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>登录 · 代理测试台</title>
<link rel="icon" href="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxMDI0IDEwMjQiPjxkZWZzPjxsaW5lYXJHcmFkaWVudCBpZD0iYmciIHgxPSIwIiB5MT0iMCIgeDI9IjEiIHkyPSIxIj48c3RvcCBvZmZzZXQ9IjAiIHN0b3AtY29sb3I9IiNGRkZGRkYiLz48c3RvcCBvZmZzZXQ9Ii41NSIgc3RvcC1jb2xvcj0iI0YwRURGRiIvPjxzdG9wIG9mZnNldD0iMSIgc3RvcC1jb2xvcj0iI0NEQzVGRiIvPjwvbGluZWFyR3JhZGllbnQ+PGxpbmVhckdyYWRpZW50IGlkPSJjIiB4MT0iMCIgeTE9IjAiIHgyPSIxIiB5Mj0iMSI+PHN0b3Agb2Zmc2V0PSIwIiBzdG9wLWNvbG9yPSIjOTQ1QkZEIi8+PHN0b3Agb2Zmc2V0PSIxIiBzdG9wLWNvbG9yPSIjNDUyOEQwIi8+PC9saW5lYXJHcmFkaWVudD48L2RlZnM+PHJlY3QgeD0iMTAwIiB5PSIxMDAiIHdpZHRoPSI4MjQiIGhlaWdodD0iODI0IiByeD0iMTg2IiBmaWxsPSJ1cmwoI2JnKSIgc3Ryb2tlPSIjRENEM0ZGIiBzdHJva2Utd2lkdGg9IjQiLz48Y2lyY2xlIGN4PSI1MTIiIGN5PSI1MTIiIHI9IjMzMCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjOTQ1QkZEIiBzdHJva2Utd2lkdGg9IjEwIiBvcGFjaXR5PSIuMjIiLz48Y2lyY2xlIGN4PSI1MTIiIGN5PSI1MTIiIHI9IjI2OCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjOTQ1QkZEIiBzdHJva2Utd2lkdGg9IjE0IiBvcGFjaXR5PSIuNDIiLz48Y2lyY2xlIGN4PSI1MTIiIGN5PSI1MTIiIHI9IjIwMCIgZmlsbD0idXJsKCNjKSIvPjxwYXRoIGQ9Ik0zOTIgNTIwaDU2bDM2LTk2IDU2IDE5MiAzNi05Nmg1NiIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjZmZmIiBzdHJva2Utd2lkdGg9IjM0IiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiLz48Y2lyY2xlIGN4PSI3NDUiIGN5PSIzMDAiIHI9IjMwIiBmaWxsPSIjQzIxQkJBIi8+PC9zdmc+">
<style>
@font-face{font-family:"HK Grotesk";src:url(data:font/woff2;base64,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) format("woff2");font-weight:400;font-display:swap}
@font-face{font-family:"HK Grotesk";src:url(data:font/woff2;base64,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) format("woff2");font-weight:500;font-display:swap}
@font-face{font-family:"HK Grotesk";src:url(data:font/woff2;base64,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) format("woff2");font-weight:600 700;font-display:swap}
body{margin:0;background:#fff;color:#000;font:14px/1.6 "HK Grotesk",-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif;letter-spacing:-.08px;-webkit-font-smoothing:antialiased;display:flex;min-height:100vh;align-items:center;justify-content:center}
.frame{background:#EEEAFB;border-radius:20px;padding:8px;box-shadow:0 0 0 1px rgba(107,65,222,.12),0 40px 64px -40px rgba(60,35,140,.45);width:min(380px,92vw)}
.box{background:#fff;border-radius:12px;padding:30px 28px 22px;box-shadow:0 0 0 1px rgba(107,65,222,.1),0 2px 6px -2px rgba(40,25,100,.1)}
h1{font-size:26px;font-weight:600;letter-spacing:-.6px;margin:0 0 22px;display:flex;align-items:center;gap:10px}
.logo{width:44px;height:44px;margin:-6px}
label{display:block;font-size:13px;color:#78757E;font-weight:500;margin:0 0 6px}
input{width:100%;box-sizing:border-box;border:1px solid #E4E4E7;background:#fff;border-radius:10px;padding:10px 13px;font:inherit;font-size:14px;margin-bottom:14px;color:#000}
input:focus{outline:none;border-color:#6B41DE;box-shadow:0 0 0 3px rgba(107,65,222,.12)}
button{width:100%;border:0;border-radius:6px;background:#000;color:#fff;font:inherit;font-size:15px;font-weight:500;height:44px;cursor:pointer;margin-top:4px}
button:hover{background:#26262B}
button:disabled{opacity:.5}
.err{color:#E5484D;font-size:13px;min-height:20px;margin-top:8px}
.tip{color:#78757E;font-size:12.5px;margin-top:6px}
</style></head><body>
<div class="frame"><form class="box" id="f">
  <h1><img src="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxMDI0IDEwMjQiPjxkZWZzPjxsaW5lYXJHcmFkaWVudCBpZD0iYmciIHgxPSIwIiB5MT0iMCIgeDI9IjEiIHkyPSIxIj48c3RvcCBvZmZzZXQ9IjAiIHN0b3AtY29sb3I9IiNGRkZGRkYiLz48c3RvcCBvZmZzZXQ9Ii41NSIgc3RvcC1jb2xvcj0iI0YwRURGRiIvPjxzdG9wIG9mZnNldD0iMSIgc3RvcC1jb2xvcj0iI0NEQzVGRiIvPjwvbGluZWFyR3JhZGllbnQ+PGxpbmVhckdyYWRpZW50IGlkPSJjIiB4MT0iMCIgeTE9IjAiIHgyPSIxIiB5Mj0iMSI+PHN0b3Agb2Zmc2V0PSIwIiBzdG9wLWNvbG9yPSIjOTQ1QkZEIi8+PHN0b3Agb2Zmc2V0PSIxIiBzdG9wLWNvbG9yPSIjNDUyOEQwIi8+PC9saW5lYXJHcmFkaWVudD48L2RlZnM+PHJlY3QgeD0iMTAwIiB5PSIxMDAiIHdpZHRoPSI4MjQiIGhlaWdodD0iODI0IiByeD0iMTg2IiBmaWxsPSJ1cmwoI2JnKSIgc3Ryb2tlPSIjRENEM0ZGIiBzdHJva2Utd2lkdGg9IjQiLz48Y2lyY2xlIGN4PSI1MTIiIGN5PSI1MTIiIHI9IjMzMCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjOTQ1QkZEIiBzdHJva2Utd2lkdGg9IjEwIiBvcGFjaXR5PSIuMjIiLz48Y2lyY2xlIGN4PSI1MTIiIGN5PSI1MTIiIHI9IjI2OCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjOTQ1QkZEIiBzdHJva2Utd2lkdGg9IjE0IiBvcGFjaXR5PSIuNDIiLz48Y2lyY2xlIGN4PSI1MTIiIGN5PSI1MTIiIHI9IjIwMCIgZmlsbD0idXJsKCNjKSIvPjxwYXRoIGQ9Ik0zOTIgNTIwaDU2bDM2LTk2IDU2IDE5MiAzNi05Nmg1NiIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjZmZmIiBzdHJva2Utd2lkdGg9IjM0IiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiLz48Y2lyY2xlIGN4PSI3NDUiIGN5PSIzMDAiIHI9IjMwIiBmaWxsPSIjQzIxQkJBIi8+PC9zdmc+" alt="" class="logo">代理测试台</h1>
  <label for="u">用户名</label>
  <input id="u" autocomplete="username" required>
  <label for="p">密码</label>
  <input id="p" type="password" autocomplete="current-password" required>
  <button id="b" type="submit">登录</button>
  <div class="err" id="e"></div>
  <div class="tip">没有账号请找管理员开通。</div>
</form></div>
<script>
document.getElementById("f").addEventListener("submit", function (ev) {
  ev.preventDefault();
  var b = document.getElementById("b"), e = document.getElementById("e");
  b.disabled = true; e.textContent = "";
  fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: document.getElementById("u").value, password: document.getElementById("p").value }) })
    .then(function (r) { return r.json().then(function (d) { if (!r.ok) throw new Error(d.error || "登录失败"); }); })
    .then(function () { location.reload(); }, function (err) { e.textContent = err.message; b.disabled = false; });
});
</script>
<script>
/* 代理测试台 · 动态背景(字符场):
   页面两侧和底部铺一层很淡的紫色小字符(0 1 : · +),越靠中间越淡、中间留白;
   字符随机闪烁换字,另有一道很淡的亮带从上往下慢慢扫过。
   不挡点击;系统开了「减少动态效果」时只画静态的一帧;标签页在后台时暂停。 */
(function () {
  if (document.getElementById("bgfx")) return;
  var cv = document.createElement("canvas"); cv.id = "bgfx";
  cv.style.cssText = "position:fixed;inset:0;width:100vw;height:100vh;z-index:-1;pointer-events:none";
  document.body.prepend(cv);
  var g = cv.getContext("2d"), dpr = Math.min(2, window.devicePixelRatio || 1);
  var CH = ["0", "1", ":", "·", "+", "0", "1", "·"], STEP = 16, cells = [], W = 0, H = 0;
  var still = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
  function weight(x, y) {               /* 两侧和底部浓,中间留白 */
    var cx = Math.abs(x / W - 0.5) * 2;          /* 0 中间 → 1 两边 */
    var side = Math.max(0, (cx - 0.55) / 0.45);  /* 中间 55% 宽度内为 0 */
    var bottom = Math.max(0, (y / H - 0.7) / 0.3) * 0.6;
    return Math.min(1, Math.pow(Math.max(side, bottom), 1.4));
  }
  function build() {
    W = innerWidth; H = innerHeight;
    cv.width = W * dpr; cv.height = H * dpr; g.setTransform(dpr, 0, 0, dpr, 0, 0);
    cells = [];
    for (var y = STEP / 2; y < H; y += STEP) for (var x = STEP / 2; x < W; x += STEP) {
      var w = weight(x, y); if (w <= 0.02 || Math.random() > 0.25 + w * 0.6) continue;
      cells.push({ x: x, y: y, w: w, c: CH[(Math.random() * CH.length) | 0], a: Math.random(), t: Math.random() * 4000 });
    }
  }
  function draw(now) {
    g.clearRect(0, 0, W, H);
    g.font = "11px 'SF Mono', ui-monospace, Menlo, monospace"; g.textAlign = "center"; g.textBaseline = "middle";
    var band = ((now / 9000) % 1.4 - 0.2) * H;   /* 慢慢往下扫的亮带 */
    for (var i = 0; i < cells.length; i++) {
      var p = cells[i];
      if (!still && now > p.t) { p.c = CH[(Math.random() * CH.length) | 0]; p.a = Math.random(); p.t = now + 600 + Math.random() * 3500; }
      var boost = still ? 0 : Math.max(0, 1 - Math.abs(p.y - band) / 120) * 0.5;
      var alpha = p.w * (0.12 + p.a * 0.28 + boost);
      g.fillStyle = "rgba(108,72,220," + alpha.toFixed(3) + ")";
      g.fillText(p.c, p.x, p.y);
    }
  }
  var raf = 0, last = 0;
  function loop(now) { if (now - last > 66) { draw(now); last = now; } raf = requestAnimationFrame(loop); }
  build(); draw(performance.now());
  if (!still) raf = requestAnimationFrame(loop);
  addEventListener("resize", function () { build(); draw(performance.now()); });
  document.addEventListener("visibilitychange", function () {
    if (still) return;
    if (document.hidden) cancelAnimationFrame(raf); else raf = requestAnimationFrame(loop);
  });
})();

</script></body></html>"""

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
