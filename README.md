# Proxy Tester

A proxy checking tool written with the Python standard library only — no third-party dependencies to install.

- **Proxy check**: tests whether an authenticated proxy can log in and connect over HTTP, HTTPS and SOCKS5, and shows the exit IP's country, city, ISP and time zone.
- **IP quality**: for every working proxy, the exit IP is checked automatically — fraud score, risk level, public blacklists (Spamhaus, Firehol, IP2Proxy, IPsum, X4Bnet) and proxy/VPN/datacenter flags from Scamalytics; a side-by-side location comparison across ipinfo, ip-api, MaxMind GeoLite, IP2Location and DB-IP that highlights databases disagreeing on the country; optional IPQS fraud score. An **overall score** (0–100, grade A–F) from [ipqs.1ms.dog](https://ipqs.1ms.dog) combines a dozen IP intelligence sources and 9 DNS blocklists, tells native from broadcast IPs, and rates fitness for streaming, AI services, captchas, account sign-up and email. Because that service only lets a visitor check its own address without a human check, the overall score is fetched through the proxy being tested; a bare IP without a proxy gets no overall score.
- **Exit consistency**: through the same proxy, 10 IP lookup sites, 7 AI services (ChatGPT, Claude, Grok…) and 6 popular sites report the exit IP and country they see. The verdict is stable, rotating (different IPs in one country — usually no sticky session) or inconsistent (different countries). Runs automatically after each successful check.
- **Native IP & UDP check**: looks up the exit IP's network in the RIR registry (APNIC, ARIN, RIPE, LACNIC, AFRINIC via RDAP), the ASN actually announcing it in BGP (flagging cloud/hosting ASNs) and its reverse DNS. A registry country that differs from the geolocated country means a broadcast IP; matching countries mean a native IP. It also runs a real SOCKS5 UDP ASSOCIATE and sends a DNS query through the proxy's UDP relay to confirm UDP actually works (games, voice calls, QUIC). Runs automatically after each successful check. Approach inspired by [native-isp-proxy-verifier](https://github.com/nanoip-org/native-isp-proxy-verifier) (MIT); the code is a separate implementation.
- **Speed test**: latency (5 requests over one reused connection: median, min, max, jitter) and download bandwidth through the proxy to `speed.cloudflare.com`, in about 10 seconds. Runs automatically after each successful check.
- **Site unlock test**: opens common websites through the proxy (AI tools, social media, search, payments, e-commerce, streaming, etc.) and reports whether each one loads, is region-restricted, or triggers a human-verification challenge, with a plain-language reason and suggestion when it fails.
- **Find IP ranges**: on the site unlock page, pick a region (a city, a whole country, or all regions) from your own IP range inventory and a website; every range is tested once through a sample IP, and the working ranges can be copied in one click. See [Find IP ranges](#find-ip-ranges).
- **Web UI**: local mode needs no login; team mode (`--server`) adds user accounts, shared custom sites, and per-user test history.
- **MCP server**: `proxy_mcp.py` exposes seven tools — `test_proxy`, `lookup_ip`, `test_unlock`, `check_ip_quality`, `test_speed`, `check_egress` and `check_native_udp` — for AI assistants such as Claude. In team mode the same tools are also served remotely at `/mcp`, alongside a JSON HTTP API, both protected by API keys.

> The web UI and result messages are currently in Chinese.

## Usage

```bash
python3 proxy_web.py                          # local mode, opens your browser
python3 proxy_test.py host:port:user:password # command-line check
```

Supported proxy formats: `host:port:user:password`, `user:password@host:port`, or `http://user:password@host:port`.

### Optional environment variables

| Variable | Purpose |
| --- | --- |
| `PROXY_TEST_DEFAULT_PORT` / `PROXY_TEST_DEFAULT_USER` / `PROXY_TEST_DEFAULT_PASS` | Default port and credentials used when only an IP is entered |
| `IPINFO_TOKEN` | ipinfo.io token for a higher geolocation quota (works without it) |
| `PROXY_TESTER_DATA` | Data directory (default `./data`) |
| `PROXY_TEST_MAXMIND_ACCOUNT` / `PROXY_TEST_MAXMIND_KEY` | Free MaxMind GeoLite account ID and license key; the GeoLite2-City database (~50 MB) is downloaded into the data directory and refreshed weekly |
| `PROXY_TEST_IPQS_KEY` | IPQualityScore API key; shows an on-demand IPQS fraud score (free tier: 1,000 lookups/month) |
| `PROXY_TEST_UDP_PORTS` | Fallback UDP ports for providers that relay UDP on a different port with the same credentials, e.g. `8886:8887,1080:1081`: when port 8886 rejects UDP, the check retries on 8887 and says which port worked |
| `PROXY_TEST_INVENTORY` | Path to the IP range inventory file for "Find IP ranges" (default `inventory.json` or `inventory.csv` in the data directory) |
| `PROXY_TEST_NO_BYPASS=1` | Disable connecting to the proxy directly around a local TUN-mode VPN |

## Team mode

```bash
python3 team.py adduser ADMIN_NAME --admin
python3 proxy_web.py --server --host 127.0.0.1 --port 7799
```

Run it behind an HTTPS reverse proxy (Caddy / Nginx). Team mode refuses to test private/internal network addresses.

### API keys, remote MCP and HTTP API

In team mode an admin can create API keys under **管理 → API 密钥** (Admin → API keys). The full key (`pt_` + 40 hex characters) is shown once in a dialog with copy buttons; only its hash is stored. Keys can be disabled, re-enabled or deleted, and every call is logged (endpoint, target host, duration, success). Calls made with a deleted key stay in the log.

Send the key as `Authorization: Bearer <key>`.

**Remote MCP** — `POST /mcp` (Streamable HTTP) exposes the same seven tools as `proxy_mcp.py`:

```bash
claude mcp add --transport http proxy-checker https://YOUR_HOST/mcp --header "Authorization: Bearer pt_..."
```

**HTTP API** — JSON in, JSON out:

| Endpoint | Body |
| --- | --- |
| `POST /api/v1/proxy/test` | `{"proxies": [...], "targets": [...], "timeout": 10}` (max 10 proxies, 3 targets) |
| `POST /api/v1/ip/lookup` | `{"ips": [...]}` (max 20) |
| `POST /api/v1/ip/quality` | `{"ip": "1.2.3.4", "proxy": "..."}` (`proxy` optional, needed for the overall score) |
| `POST /api/v1/unlock` | `{"proxy": "...", "sites": [...]}` (`sites` optional, ids from `/api/v1/sites`) |
| `POST /api/v1/speed` | `{"proxy": "..."}` |
| `POST /api/v1/egress` | `{"proxy": "..."}` |
| `POST /api/v1/isp` | `{"proxy": "..."}` or `{"ip": "1.2.3.4"}` (native/broadcast verdict; UDP is tested only with a proxy) |
| `GET /api/v1/sites` | — |

```bash
curl -X POST https://YOUR_HOST/api/v1/ip/lookup \
  -H "Authorization: Bearer pt_..." -H "Content-Type: application/json" \
  -d '{"ips": ["1.1.1.1"]}'
```

Rate limits per key: 30 calls/minute, 2,000 calls/day, and 6 calls/minute for the slow endpoints (unlock, speed, egress, isp). Like the web UI, the API refuses private/internal addresses.

## Find IP ranges

"Find IP ranges" (库存选段) answers questions like "which of my ranges in Mumbai can open irctc.co.in?". It reads an inventory file you maintain: `inventory.csv` or `inventory.json` in the data directory, or any path set in `PROXY_TEST_INVENTORY`. The file is re-read on every query, so edits apply without a restart.

CSV, one range per line (lines starting with `#` are ignored):

```
# range, region, free IPs, country code, type, test proxy
62.112.129.0/24, India-Mumbai, 201, IN, Dual ISP
45.195.244.0/24, United States-Los Angeles, 120, US, ISP, 45.195.244.93:5555:user:pass
```

JSON, a list of objects with the same fields:

```json
[{"range": "62.112.129.0/24", "region": "India-Mumbai", "free": 201, "country": "IN", "type": "Dual ISP",
  "test_ip": "62.112.129.2"}]
```

- `region` is `Country-City` (or just `Country`); the region picker groups by the part before the first `-`.
- `free` is optional; with "Only ranges with free IPs" ticked, ranges whose count is `0` are skipped.
- Each range is tested through `.2` of the range unless `test_ip` (CSV column 6) is given. A bare IP uses the default port and credentials from `PROXY_TEST_DEFAULT_*`; a full proxy line (`host:port:user:pass`) is used as is. Credentials are masked in the page.
- Up to 8 ranges are tested at a time; results are reused for 30 minutes within the page.

## Custom site list

Put a `sites.json` file (`{"sites": [...]}`, same format as `DEFAULT_SITES` in `unlock_check.py`) next to the scripts to replace the default list.

## Disclaimer

Only test proxies you own or are authorized to use. Results are based on how each website's public pages respond and are for reference only.

IP quality data comes from third-party services (Scamalytics public IP pages, ip2location.io's keyless API, ip-api.com, ipinfo.io, IPQS, and the free ipqs.1ms.dog API by [yt1988/ip-quality-test](https://github.com/yt1988/ip-quality-test), limited to 20 fresh lookups per minute) and is subject to their terms and rate limits; databases often disagree, so treat scores as indicators. The exit consistency check follows the idea and probe list of [yt1988/egresslens](https://github.com/yt1988/egresslens) (MIT). This product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com.

## License

MIT. The embedded HK Grotesk font is licensed under the SIL Open Font License 1.1.
