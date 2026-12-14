# -*- coding: utf-8 -*-
"""
IP 质量检测(全部用免费数据源),按客户咨询最多的需求挑的:

  自动查(每个出口 IP 都查,结果缓存 6 小时):
    - Scamalytics   欺诈分 / 风险等级 / 外部黑名单(Spamhaus、Firehol、IP2Proxy…)/ 代理与机房标记;
                    页面上的位置数据来自 DB-IP,顺带当作「DB-IP」一栏
    - IP2Location   免登录接口 api.ip2location.io(每天 1000 次)
    - MaxMind       GeoLite2-City 离线库(设置 PROXY_TEST_MAXMIND_ACCOUNT / PROXY_TEST_MAXMIND_KEY 后自动下载,不限次数)
    + 前端传来的 ipinfo / ip-api 结果 → 多库地区对比

  点了才查(结果缓存 24 小时):
    - IPQS          免费 key 每月 1000 次(环境变量 PROXY_TEST_IPQS_KEY)

  测速:经代理连 speed.cloudflare.com,复用一条连接测 5 次往返延迟 + 下载最多 6 秒,约 8 秒。

纯标准库。
"""

import collections
import gzip
import html
import io
import ipaddress
import json
import os
import re
import socket
import ssl
import statistics
import struct
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import proxy_test as core
import team
import unlock_check

UA = unlock_check.UA
MMDB_PATH = os.path.join(team.DATA_DIR, "GeoLite2-City.mmdb")

# ──────────────────────────── 缓存 ────────────────────────────
_CACHE = collections.OrderedDict()
_CACHE_LOCK = threading.Lock()


def _cget(key, ttl):
    with _CACHE_LOCK:
        v = _CACHE.get(key)
        if v and time.time() - v[0] < ttl:
            _CACHE.move_to_end(key)
            return v[1]
    return None


def _cput(key, val):
    with _CACHE_LOCK:
        _CACHE[key] = (time.time(), val)
        _CACHE.move_to_end(key)
        while len(_CACHE) > 2000:
            _CACHE.popitem(last=False)


def _http_get(url, timeout, headers=None, ok_status=()):
    core._PROXY_HOSTS.add(urllib.parse.urlsplit(url).hostname)  # 本机开着小火箭时直连
    req = urllib.request.Request(url, headers=dict({"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9"},
                                                   **(headers or {})))
    import http.client
    for attempt in range(4):  # 偶尔传输中断(收到半个页面),重试
        last = attempt == 3
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code in ok_status:  # 这类状态码也带着 JSON 说明,照样读出来
                return e.read().decode("utf-8", "replace")
            raise
        except http.client.IncompleteRead as e:
            if last:
                return e.partial.decode("utf-8", "replace")
        except (http.client.RemoteDisconnected, ConnectionResetError):
            if last:
                raise RuntimeError("对方断开了连接,稍后再试")
        time.sleep(0.5)


def _valid_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        raise ValueError("不是合法的 IP 地址")
    if not a.is_global:
        raise ValueError("内网 / 保留地址,不是公网 IP")
    return str(a)


def _errtext(e):
    if isinstance(e, urllib.error.HTTPError):
        if e.code == 429:
            return "查询太频繁,被限流了,稍后再试"
        if e.code in (401, 403):
            return f"被拒绝(HTTP {e.code})"
        return f"HTTP {e.code}"
    if isinstance(e, (socket.timeout, TimeoutError)) or "timed out" in str(e).lower():
        return "连接超时"
    if isinstance(e, urllib.error.URLError):
        return f"连不上({e.reason})"
    return str(e)[:160] or e.__class__.__name__


# ──────────────────────────── Scamalytics ────────────────────────────
_BL_KEYS = ("Firehol", "IP2ProxyLite", "IPsum", "Spamhaus", "X4Bnet Spambot")
_PX_KEYS = {"Anonymizing VPN": "VPN", "Tor Exit Node": "Tor 出口", "Server": "服务器",
            "Public Proxy": "公共代理", "Web Proxy": "网页代理", "Search Engine Robot": "搜索引擎爬虫"}


def _strip(s):
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", s)).split())


def scamalytics(ip, timeout=12):
    """抓 scamalytics.com/ip/<ip> 页面(免费,不用 key)。"""
    for _ in range(3):
        page = _http_get("https://scamalytics.com/ip/" + ip, timeout)
        page = re.sub(r"<!--.*?-->", "", page, flags=re.S)
        m = re.search(r'class="score"[^>]*>\s*Fraud Score:\s*(\d+)', page)
        if m and "</html>" in page.lower():
            break
        time.sleep(0.5)
    if not m:
        if re.search(r"just a moment|cf-chl|captcha", page, re.I):
            raise RuntimeError("Scamalytics 弹了人机验证,稍后再试")
        raise RuntimeError("Scamalytics 页面格式变了,没找到欺诈分")
    score = int(m.group(1))
    rm = re.search(r'class="panel_title[^"]*"[^>]*>([^<]+)<', page)
    risk = _strip(rm.group(1)) if rm else ""
    # 按小节标题切开,每节里取 <th>名称</th><td>值</td>
    sections = {}
    parts = re.split(r'<th class="title[^"]*"[^>]*>(.*?)</th>', page, flags=re.S)
    for i in range(1, len(parts) - 1, 2):
        title = _strip(parts[i])
        rows = {}
        for k, v in re.findall(r"<th>(.*?)</th>\s*<td[^>]*>(.*?)</td>", parts[i + 1], flags=re.S):
            rows.setdefault(_strip(k), _strip(v))
        sections[title] = rows
    loc = sections.get("Location", {})
    op = sections.get("Operator", {})
    bl = sections.get("External Blacklists", {})
    px = sections.get("Proxies", {})
    rp = sections.get("Residential Proxy", {})
    dc = sections.get("Datacenter", {})

    def yes(v):
        return str(v).strip().lower() == "yes"
    return {
        "score": score,
        "risk": risk,  # Low Risk / Medium Risk / High Risk / Very High Risk
        "level": _score_level(score, risk),
        "blacklists": [k for k in _BL_KEYS if yes(bl.get(k))],
        "proxy_flags": [v for k, v in _PX_KEYS.items() if yes(px.get(k))],
        "datacenter": dc.get("Datacenter", ""),  # Yes / No / Unknown
        "residential_proxy": yes(rp.get("Residential Proxy")),
        "rp_datacenter": yes(rp.get("Datacenter")),
        "rp_provider": rp.get("Last Proxy Provider", ""),
        "rp_last_seen": (rp.get("Last Seen") or "")[:10],
        "isp": op.get("ISP Name", ""), "org": op.get("Organization Name", ""), "asn": op.get("ASN", ""),
        "dbip": {"cc": loc.get("Country Code", ""), "country": loc.get("Country Name", ""),
                 "region": loc.get("State / Province", ""), "city": loc.get("City", "")},
        "url": "https://scamalytics.com/ip/" + ip,
    }


def _score_level(score, risk=""):
    r = (risk or "").lower()
    if "very high" in r or score >= 75:
        return "very_high"
    if "high" in r or score >= 50:
        return "high"
    if "medium" in r or score >= 25:
        return "medium"
    return "low"


# ──────────────────────────── IP2Location(免登录接口) ────────────────────────────
def ip2location(ip, timeout=8):
    d = json.loads(_http_get("https://api.ip2location.io/?format=json&ip=" + ip, timeout))
    if d.get("error"):
        raise RuntimeError((d["error"].get("error_message") if isinstance(d["error"], dict) else str(d["error"])))
    return {"cc": d.get("country_code", ""), "country": d.get("country_name", ""),
            "region": d.get("region_name", ""), "city": d.get("city_name", ""),
            "is_proxy": bool(d.get("is_proxy")), "as": d.get("as", ""), "asn": d.get("asn", "")}


# ──────────────────────────── MaxMind GeoLite2(离线 mmdb) ────────────────────────────
class MMDB:
    """最小的 MaxMind DB 读取器(只读,支持 24/28/32 位记录)。"""
    MARKER = b"\xab\xcd\xefMaxMind.com"

    def __init__(self, path):
        with open(path, "rb") as f:
            self.buf = f.read()
        i = self.buf.rfind(self.MARKER)
        if i < 0:
            raise ValueError("不是 MaxMind 数据库文件")
        self.meta, _ = self._decode(i + len(self.MARKER), base=0)
        self.nodes = self.meta["node_count"]
        self.rs = self.meta["record_size"]
        self.tree = (self.rs * 2 // 8) * self.nodes
        self.data = self.tree + 16
        self.ipv4_start = 0
        if self.meta.get("ip_version") == 6:
            n = 0
            for _ in range(96):
                if n >= self.nodes:
                    break
                n = self._rec(n, 0)
            self.ipv4_start = n

    def _rec(self, node, bit):
        b, rs = self.buf, self.rs
        off = node * rs * 2 // 8
        if rs == 24:
            o = off + bit * 3
            return int.from_bytes(b[o:o + 3], "big")
        if rs == 28:
            mid = b[off + 3]
            if bit == 0:
                return ((mid & 0xF0) << 20) | int.from_bytes(b[off:off + 3], "big")
            return ((mid & 0x0F) << 24) | int.from_bytes(b[off + 4:off + 7], "big")
        if rs == 32:
            o = off + bit * 4
            return int.from_bytes(b[o:o + 4], "big")
        raise ValueError("不支持的记录长度")

    def lookup(self, ip):
        a = ipaddress.ip_address(ip)
        bits = a.max_prefixlen
        node = self.ipv4_start if a.version == 4 else 0
        n = int(a)
        for i in range(bits):
            if node >= self.nodes:
                break
            node = self._rec(node, (n >> (bits - 1 - i)) & 1)
        if node == self.nodes or node < self.nodes:
            return None
        off = node - self.nodes - 16 + self.data
        return self._decode(off, base=self.data)[0]

    def _decode(self, off, base):
        b = self.buf
        ctrl = b[off]
        off += 1
        t = ctrl >> 5
        if t == 1:  # 指针
            ss = (ctrl >> 3) & 3
            v = ctrl & 7
            if ss == 0:
                p = (v << 8) | b[off]
                off += 1
            elif ss == 1:
                p = ((v << 16) | int.from_bytes(b[off:off + 2], "big")) + 2048
                off += 2
            elif ss == 2:
                p = ((v << 24) | int.from_bytes(b[off:off + 3], "big")) + 526336
                off += 3
            else:
                p = int.from_bytes(b[off:off + 4], "big")
                off += 4
            val, _ = self._decode(base + p, base)
            return val, off
        if t == 0:
            t = 7 + b[off]
            off += 1
        size = ctrl & 0x1F
        if size == 29:
            size = 29 + b[off]
            off += 1
        elif size == 30:
            size = 285 + int.from_bytes(b[off:off + 2], "big")
            off += 2
        elif size == 31:
            size = 65821 + int.from_bytes(b[off:off + 3], "big")
            off += 3
        if t == 2:
            return b[off:off + size].decode("utf-8", "replace"), off + size
        if t == 3:
            return struct.unpack(">d", b[off:off + 8])[0], off + 8
        if t == 4:
            return b[off:off + size], off + size
        if t in (5, 6, 9, 10):
            return int.from_bytes(b[off:off + size], "big"), off + size
        if t == 8:
            return int.from_bytes(b[off:off + size].rjust(4, b"\0"), "big", signed=True), off + size
        if t == 7:
            m = {}
            for _ in range(size):
                k, off = self._decode(off, base)
                v, off = self._decode(off, base)
                m[k] = v
            return m, off
        if t == 11:
            arr = []
            for _ in range(size):
                v, off = self._decode(off, base)
                arr.append(v)
            return arr, off
        if t == 14:
            return bool(size), off
        if t == 15:
            return struct.unpack(">f", b[off:off + 4])[0], off + 4
        raise ValueError(f"未知数据类型 {t}")


_MMDB = {"db": None, "mtime": 0, "lock": threading.Lock(), "updating": False, "msg": ""}


def _mmdb():
    try:
        mt = os.path.getmtime(MMDB_PATH)
    except OSError:
        return None
    with _MMDB["lock"]:
        if _MMDB["db"] is None or _MMDB["mtime"] != mt:
            _MMDB["db"] = MMDB(MMDB_PATH)
            _MMDB["mtime"] = mt
        return _MMDB["db"]


def maxmind(ip):
    db = _mmdb()
    if db is None:
        return None
    r = db.lookup(ip) or {}

    def name(x):
        return ((x or {}).get("names") or {}).get("en", "")
    subs = r.get("subdivisions") or [{}]
    return {"cc": (r.get("country") or {}).get("iso_code", ""), "country": name(r.get("country")),
            "region": name(subs[0]), "city": name(r.get("city")),
            "build": time.strftime("%Y-%m-%d", time.localtime(db.meta.get("build_epoch", 0)))}


def maxmind_status():
    st = {"installed": os.path.exists(MMDB_PATH), "updating": _MMDB["updating"], "msg": _MMDB["msg"]}
    if st["installed"]:
        st["updated"] = time.strftime("%Y-%m-%d", time.localtime(os.path.getmtime(MMDB_PATH)))
    return st


def update_maxmind(account, key, wait=False):
    """用 MaxMind 免费账号下载 GeoLite2-City(约 60MB),放到数据目录。"""
    def run():
        _MMDB["updating"] = True
        _MMDB["msg"] = "正在下载 MaxMind 离线库…"
        try:
            url = "https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz"
            req = urllib.request.Request(url, headers={"User-Agent": "proxy-tester"})
            import base64
            req.add_header("Authorization", "Basic " + base64.b64encode(f"{account}:{key}".encode()).decode())
            core._PROXY_HOSTS.add("download.maxmind.com")
            class _NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *a, **k):
                    return None
            try:  # 下载地址会 302 跳到存储服务的签名链接,跳转后不能再带账号密码(否则 400)
                with urllib.request.build_opener(_NoRedirect).open(req, timeout=60) as r:
                    raw = r.read()
            except urllib.error.HTTPError as e:
                if e.code not in (301, 302, 303, 307, 308) or not e.headers.get("Location"):
                    raise
                loc = e.headers["Location"]
                core._PROXY_HOSTS.add(urllib.parse.urlsplit(loc).hostname)
                import http.client
                for attempt in range(4):  # 大文件偶尔传输中断,重试
                    try:
                        with urllib.request.urlopen(urllib.request.Request(loc, headers={"User-Agent": "proxy-tester"}),
                                                    timeout=300) as r:
                            raw = r.read()
                        break
                    except (http.client.IncompleteRead, ConnectionResetError, socket.timeout):
                        if attempt == 3:
                            raise RuntimeError("下载中断了好几次,稍后再试")
                        time.sleep(2)
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
                mem = next((m for m in tf.getmembers() if m.name.endswith(".mmdb")), None)
                if not mem:
                    raise RuntimeError("压缩包里没有 mmdb 文件")
                data = tf.extractfile(mem).read()
            os.makedirs(team.DATA_DIR, exist_ok=True)
            tmp = MMDB_PATH + ".tmp"
            with open(tmp, "wb") as f:
                f.write(data)
            MMDB(tmp)  # 校验能打开
            os.replace(tmp, MMDB_PATH)
            _MMDB["msg"] = "MaxMind 离线库已更新(" + time.strftime("%Y-%m-%d") + ")"
        except urllib.error.HTTPError as e:
            _MMDB["msg"] = ("MaxMind 账号 ID 或 License Key 不对" if e.code in (401, 403)
                            else f"下载 MaxMind 离线库失败:HTTP {e.code}")
        except Exception as e:
            _MMDB["msg"] = "下载 MaxMind 离线库失败:" + _errtext(e)
        finally:
            _MMDB["updating"] = False
    if wait:
        run()
    else:
        threading.Thread(target=run, daemon=True).start()
    return maxmind_status()


def maxmind_auto_update(get_cfg):
    """后台线程:离线库超过 7 天就重新下载(MaxMind 每周二、周五更新)。"""
    def loop():
        while True:
            try:
                cfg = get_cfg() or {}
                if cfg.get("mm_account") and cfg.get("mm_key") and not _MMDB["updating"]:
                    age = time.time() - (os.path.getmtime(MMDB_PATH) if os.path.exists(MMDB_PATH) else 0)
                    if age > 7 * 86400:
                        update_maxmind(cfg["mm_account"], cfg["mm_key"], wait=True)
            except Exception:
                pass
            time.sleep(6 * 3600)
    threading.Thread(target=loop, daemon=True).start()


# ──────────────────────────── IPQS(点了才查) ────────────────────────────
def ipqs(ip, key, timeout=12):
    url = (f"https://ipqualityscore.com/api/json/ip/{urllib.parse.quote(key)}/{ip}"
           "?strictness=1&allow_public_access_points=true&lighter_penalties=false")
    d = json.loads(_http_get(url, timeout))
    if not d.get("success"):
        msg = d.get("message") or "查询失败"
        if "credits" in msg.lower() or "quota" in msg.lower() or "exceeded" in msg.lower():
            msg = "本月免费额度(1000 次)已用完"
        elif "invalid" in msg.lower() and "key" in msg.lower():
            msg = "IPQS key 不对"
        raise RuntimeError(msg)
    s = int(d.get("fraud_score") or 0)
    flags = [n for n, k in (("代理", "proxy"), ("VPN", "vpn"), ("Tor", "tor"), ("近期有滥用", "recent_abuse"),
                            ("机器人行为", "bot_status")) if d.get(k)]
    return {"score": s, "level": _score_level(s), "flags": flags,
            "connection": d.get("connection_type", ""), "isp": d.get("ISP", ""),
            "abuse_velocity": d.get("abuse_velocity", ""),
            "geo": {"cc": d.get("country_code", ""), "region": d.get("region", ""), "city": d.get("city", "")}}


# ──────────────────────────── 多库地区对比 ────────────────────────────
def _norm_city(s):
    s = (s or "").lower()
    s = re.sub(r"\(.*?\)", "", s)
    return re.sub(r"[^a-z0-9一-鿿]", "", s)


def compare_geo(rows):
    """rows: [{"source", "cc", "loc"}]。按国家代码投票,和多数不一致的标出来。"""
    have = [r for r in rows if r.get("cc")]
    cnt = collections.Counter(r["cc"].upper() for r in have)
    major = cnt.most_common(1)[0][0] if cnt else ""
    for r in rows:
        r["mismatch"] = bool(r.get("cc")) and r["cc"].upper() != major
    cities = {_norm_city(r.get("city")) for r in have if r["cc"].upper() == major and r.get("city")}
    return {"rows": rows, "country": major, "consistent": len(cnt) <= 1,
            "city_consistent": len(cities) <= 1, "n": len(have)}


def _row(source, d, note=""):
    if not d:
        return None
    loc = " ".join(x for x in (d.get("country") or d.get("cc"), d.get("region"), d.get("city")) if x)
    return {"source": source, "cc": (d.get("cc") or "").upper(), "city": d.get("city", ""), "loc": loc, "note": note}


# ──────────────────────────── 1ms IPQS(ipqs.1ms.dog,开源 yt1988/ip-quality-test) ────────────────────────────
# 免 key 汇总十几个情报源 + 9 个 DNS 黑名单,给 0–100 综合分(越高越干净)和 A–F 等级,以及各用途适合度。
_ONEMS_USES = {"stream": "流媒体", "ai": "AI 服务", "captcha": "少验证码", "account": "注册/养号", "mail": "发邮件"}
_ONEMS_LV = {"good": "适合", "warn": "一般", "bad": "不适合"}
_ONEMS_WHY = {
    "u_stream_ok": "没被标记,流媒体一般能用", "u_stream_vpn": "多数来源标记为 VPN/代理,流媒体大多会拦",
    "u_stream_dc": "机房 IP,流媒体常拦", "u_stream_flag": "有来源标记代理,流媒体可能拦",
    "u_stream_geo": "注册地和实际位置不同(或各库国家不一),可能被判错地区",
    "u_ai_ok": "AI 服务一般能用", "u_ai_region": "所在国家不在 AI 服务支持范围",
    "u_ai_risk": "风险分高或是 Tor,AI 服务可能直接拒绝", "u_ai_dc": "机房 IP 且有代理标记,AI 服务可能要验证",
    "u_captcha_ok": "很少遇到验证码", "u_captcha_some": "会遇到一些验证码", "u_captcha_bad": "验证码会很多",
    "u_account_ok": "注册/养号风险低", "u_account_some": "有代理标记或是机房,注册/养号有风险",
    "u_account_bad": "风险分高或有滥用记录,不适合注册/养号",
    "u_mail_ok": "发信条件正常", "u_mail_listed": "在 DNS 黑名单里,发信会被拒",
    "u_mail_home": "家宽 IP,邮件服务商通常不收", "u_mail_rdns": "没有反向解析,发信易进垃圾箱",
    "u_mail_fcrdns": "反向解析对不上,发信易进垃圾箱",
}
_ONEMS_NOTES = {
    "n_anon": "{n} 个来源标记为代理/VPN", "n_noanon": "没有来源标记为代理/VPN", "n_tor": "Tor 出口",
    "n_type_hosting": "网络类型:机房", "n_type_residential": "网络类型:家宽", "n_type_mobile": "网络类型:移动网络",
    "n_type_business": "网络类型:企业", "n_type_education": "网络类型:教育网", "n_type_government": "网络类型:政府",
    "n_type_guess": "网络类型是推测的", "n_cgnat": "移动网络,多人共用出口很常见",
    "n_native": "原生 IP(注册地 {reg})", "n_broadcast": "广播 IP(注册地 {reg},实际在 {cc})",
    "n_broadcast_as": "广播 IP(ASN 注册在 {reg},实际在 {cc})", "n_geo_split": "各库国家不一致:{list}",
    "n_risk_low": "风险分低({v})", "n_risk_mid": "风险分中等({v})", "n_risk_high": "风险分高({v})",
    "n_abuser": "{n} 个来源有滥用/攻击记录", "n_dnsbl_ok": "{of} 个 DNS 黑名单都没收录",
    "n_dnsbl": "被 {n}/{of} 个 DNS 黑名单收录:{list}", "n_lists": "在公开恶意 IP 列表里出现 {v} 次(IPsum)",
    "n_drop": "在 Spamhaus DROP 列表里", "n_asndrop": "所属 ASN 在 Spamhaus ASN-DROP 列表里",
    "n_torrelay": "是 Tor 中继", "n_unannounced": "网段没有在公网路由里宣告", "n_rpki_invalid": "路由 RPKI 校验失败",
    "n_fcrdns_no": "反向解析对不上", "n_relay": "Apple 专用代理(iCloud Private Relay)出口", "n_bogon": "保留/未分配地址",
    "n_edge": "CDN 边缘地址", "n_cloud": "云厂商网段:{p}", "n_near_bad": "同 /24 网段里有被标记的 IP",
    "n_near_dc": "同 /24 网段几乎都是机房 IP", "n_near": "同 /24 网段情况", "n_route_low": "只有 {seen}/{of} 个路由观测点看得到这个网段",
    "n_route_moas": "网段被 {n} 个 ASN 同时宣告", "n_otx_white": "在 OTX 白名单", "n_otx": "被 {n} 条威胁情报提到(OTX)",
    "n_otx_some": "被 {n} 条威胁情报提到(OTX)", "n_anycast": "Anycast 地址", "n_scan_tags": "扫描标签:{list}",
    "n_ports": "开放端口:{list}", "n_risky_ports": "开放了高风险端口:{list}",
}


def _onems_note(n):
    k, p = n.get("k", ""), n.get("p") or {}
    p = {a: ("、".join(map(str, b[:8])) if isinstance(b, list) else b) for a, b in p.items()}
    t = _ONEMS_NOTES.get(k)
    if not t:
        return ""
    try:
        return t.format(**p)
    except (KeyError, IndexError):
        return t.split("{")[0].strip()


_ONEMS_ERR = {"rate": "查询太频繁,被限流了,稍后再试",
              "turnstile": "这个网站现在只让「查自己的 IP」,查别的 IP 要真人验证;只给 IP、没给代理时查不了",
              "no_token": "这个网站现在只让「查自己的 IP」;只给 IP、没给代理时查不了",
              "bad_token": "这个网站现在只让「查自己的 IP」;只给 IP、没给代理时查不了"}


def _onems_via_proxy(proxy, ip, timeout):
    """经客户代理打开 /api/check(不带 ip):网站把它当成「查访问者自己的 IP」,不需要真人验证。"""
    import proxy_test as core
    import unlock_check
    px = core.parse_proxy(proxy)
    last, seen = None, None
    for mode in ("http", "socks5", "http"):   # 出口变了就再试,轮换代理偶尔会转回原来的 IP
        try:
            r = unlock_check.fetch(px, mode, "https://ipqs.1ms.dog/api/check?format=json", timeout, follow=2,
                                   headers={"Accept": "application/json"})
        except Exception as e:
            last = e
            continue
        try:
            j = json.loads(r.text)
        except ValueError:
            last = RuntimeError(f"返回的不是 JSON(HTTP {r.status})")
            continue
        if j.get("ip") and j["ip"] != ip:
            seen = j["ip"]
            continue
        return j
    if seen:
        raise RuntimeError(f"轮换代理:每次请求出口 IP 都不一样(这次是 {seen}),查不到 {ip} 的综合评分")
    raise RuntimeError("经代理查询失败:" + _errtext(last))


def onems(ip, timeout=40, proxy=None):
    """ipqs.1ms.dog 的 JSON 接口(免 key;新查询每分钟限 20 次,命中它的缓存不限)。
    2026-12 起它查「别人的 IP」要 Cloudflare 真人验证,查「自己的 IP」免验证:有代理时经代理去查。"""
    if proxy:
        j = _onems_via_proxy(proxy, ip, min(timeout, 30))
    else:
        j = json.loads(_http_get("https://ipqs.1ms.dog/api/check?format=json&ip=" + urllib.parse.quote(ip), timeout,
                                 {"Accept": "application/json"}, ok_status=(401, 403, 429)))
    if j.get("error"):
        raise RuntimeError(_ONEMS_ERR.get(j["error"], j["error"]))
    sm = j.get("summary") or {}
    listed = [b.get("name") or b.get("id") for b in (j.get("dnsbl") or []) if b.get("listed")]
    uses = []
    for k, v in (j.get("uses") or {}).items():
        if k in _ONEMS_USES and isinstance(v, dict):
            uses.append({"k": k, "name": _ONEMS_USES[k], "lv": v.get("lv", ""), "lv_text": _ONEMS_LV.get(v.get("lv"), ""),
                         "why": _ONEMS_WHY.get(v.get("why"), "")})
    notes = [{"lv": n.get("lv", ""), "text": _onems_note(n)} for n in (j.get("notes") or [])]
    conf = j.get("confidence") or {}
    return {"score": j.get("score"), "grade": j.get("grade", ""), "type": sm.get("type", ""),
            "native": sm.get("native"), "reg_cc": sm.get("regCc", ""), "cc": sm.get("cc", ""), "city": sm.get("city", ""),
            "org": sm.get("org", ""), "dnsbl_listed": listed, "dnsbl_total": len(j.get("dnsbl") or []),
            "uses": uses, "notes": [n for n in notes if n["text"]], "sources": conf.get("sources"),
            "link": "https://ipqs.1ms.dog/?ip=" + ip}


# ──────────────────────────── 汇总(自动查的部分) ────────────────────────────
_POOL = ThreadPoolExecutor(max_workers=12)


def quality(payload, geo_fn=None):
    """payload: {ip, geo?}。没传 geo 时用 geo_fn(ip) 和其他来源并行查归属地(ipinfo + ip-api)。"""
    ip = _valid_ip(str(payload.get("ip") or "").strip())
    g = payload.get("geo") if isinstance(payload.get("geo"), dict) and payload.get("geo") else None
    gf = _POOL.submit(geo_fn, ip) if (g is None and geo_fn) else None
    hit = _cget(("q", ip), 6 * 3600)
    if hit is None:
        jobs = {"scam": _POOL.submit(scamalytics, ip), "i2l": _POOL.submit(ip2location, ip),
                "onems": _POOL.submit(onems, ip, 40, str(payload.get("proxy") or "").strip() or None)}
        hit = {"ip": ip}
        for k, f in jobs.items():
            try:
                hit[k] = f.result(timeout=45 if k == "onems" else 20)
            except Exception as e:
                hit[k] = {"error": _errtext(e)}
        try:
            hit["mm"] = maxmind(ip)
        except Exception as e:
            hit["mm"] = {"error": "MaxMind 离线库读取失败:" + _errtext(e)}
        hit["at"] = time.strftime("%Y-%m-%d %H:%M")
        if not (hit["scam"].get("error") or hit["i2l"].get("error") or hit["onems"].get("error")):  # 有失败的不缓存,下次重查
            _cput(("q", ip), hit)
    out = dict(hit)
    if gf is not None:
        try:
            g = gf.result(timeout=20) or {}
        except Exception:
            g = {}
        out["geo"] = g
    g = g or {}
    rows = []
    if g.get("country") and len(str(g.get("country"))) == 2:  # ipinfo 标准接口
        rows.append({"source": "ipinfo", "cc": str(g["country"]).upper(), "city": str(g.get("city") or ""),
                     "loc": " ".join(str(x) for x in (g.get("country"), g.get("region"), g.get("city")) if x)})
    elif g.get("country_code"):  # ipinfo Lite
        rows.append({"source": "ipinfo", "cc": str(g["country_code"]).upper(), "city": "",
                     "loc": str(g.get("country") or g["country_code"])})
    ia = g.get("ipapi_geo") if isinstance(g.get("ipapi_geo"), dict) else None
    if ia:
        rows.append(_row("ip-api", ia))
    if hit.get("mm") and not hit["mm"].get("error"):
        rows.append(_row("MaxMind", hit["mm"], "免费 GeoLite 库(This product includes GeoLite Data created by MaxMind),和官网付费版可能不同"))
    if not hit["i2l"].get("error"):
        rows.append(_row("IP2Location", hit["i2l"]))
    if not hit["scam"].get("error"):
        rows.append(_row("DB-IP", hit["scam"].get("dbip"), "取自 Scamalytics 页面"))
    out["geo_compare"] = compare_geo([r for r in rows if r])
    out["mm_installed"] = os.path.exists(MMDB_PATH)
    return out


def extra(payload, cfg):
    """点了才查的来源:which = ipqs。"""
    ip = _valid_ip(str(payload.get("ip") or "").strip())
    which = payload.get("which")
    hit = _cget((which, ip), 24 * 3600)
    if hit is not None:
        return dict(hit, cached=True)
    try:
        if which == "ipqs":
            if not cfg.get("ipqs_key"):
                raise RuntimeError("没有设置环境变量 PROXY_TEST_IPQS_KEY")
            r = ipqs(ip, cfg["ipqs_key"])
        else:
            raise ValueError("未知来源")
    except ValueError:
        raise
    except Exception as e:
        return {"error": _errtext(e)}
    r["at"] = time.strftime("%Y-%m-%d %H:%M")
    _cput((which, ip), r)
    return r


# ──────────────────────────── 测速 ────────────────────────────
SPEED_HOST = "speed.cloudflare.com"


class _SpeedConn:
    """测速用的长连接:建一次隧道 + TLS,之后的请求都复用它(延迟只算请求往返,不含握手)。"""

    def __init__(self, px, mode, timeout, ctx):
        self.args = (SPEED_HOST, 443, px, mode, timeout, ctx)
        self.conn = None
        self.connect_ms = None

    def _open(self):
        self.close()
        self.conn = unlock_check._ProxiedHTTPS(*self.args)
        t0 = time.perf_counter()
        self.conn.connect()
        self.connect_ms = (time.perf_counter() - t0) * 1000

    def get(self, nbytes, deadline=None):
        """返回 (首字节毫秒, 收到字节数, 下载秒数)。连接断了自动重连一次。"""
        for attempt in range(2):
            if self.conn is None:
                self._open()
            try:
                t1 = time.perf_counter()
                self.conn.request("GET", f"/__down?bytes={nbytes}",
                                  headers={"User-Agent": UA, "Accept-Encoding": "identity"})
                r = self.conn.getresponse()
                t2 = time.perf_counter()
                if r.status != 200:
                    raise RuntimeError(f"测速服务器返回 HTTP {r.status}")
                got, cut = 0, False
                while True:
                    chunk = r.read(65536)
                    if not chunk:
                        break
                    got += len(chunk)
                    if deadline and time.perf_counter() > deadline:
                        cut = True
                        break
                t3 = time.perf_counter()
                if cut or r.will_close:
                    self.close()  # 没读完的连接不能再复用
                return (t2 - t1) * 1000, got, t3 - t2
            except (ConnectionError, OSError, http_client_errors()) as e:
                self.close()
                if attempt:
                    raise e

    def close(self):
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:
                pass
            self.conn = None


def http_client_errors():
    import http.client
    return (http.client.HTTPException,)


def speed(payload):
    """约 8 秒:建连 → 复用连接测 5 次请求往返 → 下载最多 6 秒。"""
    line = str(payload.get("proxy") or "").strip()
    px = core.parse_proxy(line)
    ctx = ssl.create_default_context()
    want = payload.get("mode")
    modes = [want] if want in ("http", "socks5") else ["http", "socks5"]
    sc, mode, err = None, None, ""
    for m in modes:
        c = _SpeedConn(px, m, 8, ctx)
        try:
            c._open()
            sc, mode = c, m
            break
        except Exception as e:
            c.close()
            err = str(e) if isinstance(e, unlock_check.TunnelError) else core.explain(e)
    if not sc:
        return {"error": "代理连不上测速服务器:" + err}
    try:
        rtt_ms, fails = [], 0
        try:
            sc.get(0)  # 第一次请求常带额外开销(慢启动、服务器侧缓存),不计入
        except Exception:
            pass
        for _ in range(5):
            try:
                rtt_ms.append(sc.get(0)[0])
            except Exception:
                fails += 1
        res = {"mode": mode, "samples": len(rtt_ms), "fails": fails, "conn_med": sc.connect_ms}
        if rtt_ms:
            res.update({"rtt_med": statistics.median(rtt_ms), "rtt_min": min(rtt_ms), "rtt_max": max(rtt_ms),
                        "jitter": (statistics.pstdev(rtt_ms) if len(rtt_ms) > 1 else 0)})
        try:
            _, got, secs = sc.get(10_000_000, deadline=time.perf_counter() + 6)
            if got and secs > 0:
                res.update({"dl_bytes": got, "dl_secs": secs, "mbps": got * 8 / secs / 1e6})
        except Exception as e:
            res["dl_error"] = str(e) if isinstance(e, unlock_check.TunnelError) else core.explain(e)
    finally:
        sc.close()
    res["grade"] = _speed_grade(res)
    res["at"] = time.strftime("%Y-%m-%d %H:%M")
    return res


def _speed_grade(r):
    med, mb = r.get("rtt_med"), r.get("mbps")
    if med is None:
        return "fail"
    if med <= 300 and (mb or 0) >= 10 and r.get("fails", 0) == 0:
        return "good"
    if med <= 800 and (mb or 0) >= 2:
        return "ok"
    return "slow"


def env_cfg():
    """开源版的配置都来自环境变量。"""
    return {"ipqs_key": os.environ.get("PROXY_TEST_IPQS_KEY") or "",
            "mm_account": os.environ.get("PROXY_TEST_MAXMIND_ACCOUNT") or "",
            "mm_key": os.environ.get("PROXY_TEST_MAXMIND_KEY") or ""}
