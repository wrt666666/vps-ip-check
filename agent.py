#!/usr/bin/env python3
"""VPS IP 线路检测 agent：IP 属性 + 三网回程 + 延迟丢包。

只用 Python 标准库。回程追踪依赖系统 traceroute / tracepath / mtr 任一工具。
用法：
  python3 agent.py                      # 本地输出 JSON + 结论
  python3 agent.py --server https://example.com   # 上传并生成网页报告
  python3 agent.py --full               # 13 个三网目标（默认 3 个）
  python3 agent.py --mask-ip            # 报告里打码 IP 末段
"""
import argparse
import ipaddress
import json
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

VERSION = "0.4.0"

TARGETS_DEFAULT = [
    {"carrier": "电信", "city": "上海", "ip": "202.96.209.133"},
    {"carrier": "联通", "city": "北京", "ip": "202.106.0.20"},
    {"carrier": "移动", "city": "广东", "ip": "211.136.192.6"},
]
TARGETS_FULL_EXTRA = [
    {"carrier": "电信", "city": "广州", "ip": "58.60.188.222"},
    {"carrier": "联通", "city": "上海", "ip": "210.22.97.1"},
    {"carrier": "移动", "city": "上海", "ip": "211.136.112.200"},
    {"carrier": "电信", "city": "成都", "ip": "61.139.2.69"},
    {"carrier": "电信", "city": "南京", "ip": "218.2.135.1"},
    {"carrier": "联通", "city": "广州", "ip": "221.5.88.88"},
    {"carrier": "联通", "city": "成都", "ip": "119.6.6.6"},
    {"carrier": "移动", "city": "北京", "ip": "221.130.33.52"},
    {"carrier": "移动", "city": "南京", "ip": "221.131.143.69"},
    {"carrier": "移动", "city": "杭州", "ip": "211.140.13.188"},
]

# ASN -> 线路名
ASN_LINES = {
    4809: "电信CN2",
    4134: "电信163",
    9929: "联通9929",
    4837: "联通4837",
    58807: "移动CMIN2",
    58453: "移动CMI",
    9808: "移动骨干",
}
# ASN 缺失时的网段兜底（仅作线索）
PREFIX_LINES = [
    ("59.43.", "电信CN2"),
    ("202.97.", "电信163"),
    ("218.105.", "联通9929"),
    ("210.51.", "联通9929"),
    ("219.158.", "联通4837"),
    ("223.120.", "移动CMI"),
]

DNSBLS = ["zen.spamhaus.org", "bl.spamcop.net", "dnsbl.sorbs.net"]

BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
UNLOCK_TARGETS = [
    ("Netflix", "https://www.netflix.com/title/80018499"),
    ("Disney+", "https://www.disneyplus.com/"),
    ("TikTok", "https://www.tiktok.com/"),
    ("ChatGPT", "https://chatgpt.com/"),
]


def http_get(url, timeout=8):
    req = urllib.request.Request(url, headers={"User-Agent": f"vps-ip-check/{VERSION}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def http_post_json(url, payload, timeout=15):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/json", "User-Agent": f"vps-ip-check/{VERSION}"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def public_ip(v6=False):
    urls = ["https://api6.ipify.org"] if v6 else ["https://api.ipify.org", "https://ifconfig.me/ip"]
    for u in urls:
        try:
            ip = http_get(u, timeout=6).strip()
            ipaddress.ip_address(ip)
            return ip
        except Exception:
            continue
    return None


def ip_info(ip):
    """ip-api 免费接口：归属地 / ASN / 机房家宽 / 代理标记。"""
    if not ip:
        return {}
    fields = "status,country,regionName,city,isp,org,as,asname,proxy,hosting,mobile,query"
    try:
        d = json.loads(http_get(f"http://ip-api.com/json/{ip}?fields={fields}&lang=zh-CN"))
        if d.get("status") == "success":
            return d
    except Exception:
        pass
    return {}


def ip_type(info):
    if not info:
        return "未知"
    if info.get("mobile"):
        return "移动网络"
    if info.get("hosting"):
        return "机房IP"
    if info.get("proxy"):
        return "代理/VPN标记"
    return "家宽/非机房"


def dnsbl_check(ip):
    """查几个常见 DNS 黑名单。返回 {名单: 是否上榜}，查询失败记 None。"""
    out = {}
    try:
        rev = ".".join(reversed(ip.split(".")))
    except Exception:
        return out
    for bl in DNSBLS:
        try:
            addrs = socket.gethostbyname_ex(f"{rev}.{bl}")[2]
            # 真上榜返回 127.0.0.x；127.255.255.x 是查询被拒（如公共 DNS），
            # 其他地址多半是假 DNS 拦截，都只能算查不了。
            if any(a.startswith("127.") and not a.startswith("127.255.") for a in addrs):
                out[bl] = True
            else:
                out[bl] = None
        except socket.gaierror as e:
            # NXDOMAIN = 未上榜；其他错误视为查不了
            out[bl] = False if e.errno in (-2, -5, 11001) else None
        except Exception:
            out[bl] = None
    return out


def port25_check():
    try:
        with socket.create_connection(("gmail-smtp-in.l.google.com", 25), timeout=6):
            return True
    except Exception:
        return False


def ping_stats(ip, count=5):
    """系统 ping 解析丢包与平均延迟。"""
    if not shutil.which("ping"):
        return tcp_ping_stats(ip, count)
    try:
        p = subprocess.run(
            ["ping", "-c", str(count), "-W", "2", "-n", ip],
            capture_output=True, text=True, timeout=count * 3 + 5,
        )
        text = p.stdout + p.stderr
    except Exception as e:
        return {"loss_pct": None, "avg_ms": None, "error": str(e)}
    loss = None
    m = re.search(r"([\d.]+)%\s*packet loss", text)
    if m:
        loss = float(m.group(1))
    avg = None
    m = re.search(r"=\s*[\d.]+/([\d.]+)/", text)
    if m:
        avg = float(m.group(1))
    if loss is None and avg is None:
        # ping 无权限或被禁时，退到 TCP 53 建连测延迟（目标多为运营商 DNS）
        return tcp_ping_stats(ip, count)
    return {"loss_pct": loss, "avg_ms": avg, "method": "icmp"}


def tcp_ping_stats(ip, count=5, port=53):
    times, fails = [], 0
    for _ in range(count):
        t = time.time()
        try:
            with socket.create_connection((ip, port), timeout=3):
                times.append((time.time() - t) * 1000)
        except Exception:
            fails += 1
    if not times:
        return {"loss_pct": 100.0, "avg_ms": None, "method": f"tcp{port}"}
    return {
        "loss_pct": round(fails / count * 100, 1),
        "avg_ms": round(sum(times) / len(times), 1),
        "method": f"tcp{port}",
    }


def parse_traceroute(text):
    """解析 traceroute/tracepath/mtr 文本输出，返回 [{hop, ip, ms}]。"""
    hops = []
    for line in text.splitlines():
        m = re.match(r"\s*(\d+)[.:]?\s+(.*)", line)
        if not m:
            continue
        hop_no = int(m.group(1))
        rest = m.group(2)
        ip_m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", rest)
        ms_m = re.search(r"([\d.]+)\s*ms", rest)
        hops.append({
            "hop": hop_no,
            "ip": ip_m.group(1) if ip_m else None,
            "ms": float(ms_m.group(1)) if ms_m else None,
        })
    # 去重：同一 hop 只留第一条
    seen, out = set(), []
    for h in hops:
        if h["hop"] in seen:
            continue
        seen.add(h["hop"])
        out.append(h)
    return out


def traceroute(ip):
    """依次尝试 traceroute / tracepath / mtr。"""
    cmds = []
    if shutil.which("traceroute"):
        cmds.append(["traceroute", "-n", "-w", "2", "-q", "1", "-m", "30", ip])
    if shutil.which("tracepath"):
        cmds.append(["tracepath", "-n", "-m", "30", ip])
    if shutil.which("mtr"):
        cmds.append(["mtr", "--report", "--report-cycles", "1", "-n", ip])
    if not cmds:
        return [], "未找到 traceroute/tracepath/mtr，请先安装：apt-get install -y traceroute（或 yum install -y traceroute）"
    last_err = None
    for cmd in cmds:
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
            hops = parse_traceroute(p.stdout)
            if hops:
                return hops, None
            last_err = (p.stderr or p.stdout or "").strip()[:200]
        except subprocess.TimeoutExpired:
            last_err = "追踪超时"
        except Exception as e:
            last_err = str(e)
    return [], last_err or "追踪无结果"


COUNTRY_NORM = {
    "中華人民共和國": "中国", "中华人民共和国": "中国", "China": "中国",
    "美國": "美国", "United States": "美国", "USA": "美国",
    "香港": "香港", "Hong Kong": "香港", "日本": "日本", "Japan": "日本",
    "新加坡": "新加坡", "Singapore": "新加坡", "韓國": "韩国", "South Korea": "韩国",
    "臺灣": "台湾", "Taiwan": "台湾", "英國": "英国", "United Kingdom": "英国",
    "德國": "德国", "Germany": "德国", "荷蘭": "荷兰", "Netherlands": "荷兰",
    "法國": "法国", "France": "法国", "俄羅斯": "俄罗斯", "Russia": "俄罗斯",
    "印度": "印度", "India": "印度", "澳大利亞": "澳大利亚", "Australia": "澳大利亚",
    "加拿大": "加拿大", "Canada": "加拿大", "南非": "南非", "South Africa": "南非",
}


def asn_lookup(ips):
    """批量查跳点 IP 的 ASN（ip-api batch），返回 {ip: {asn, isp, country}}。"""
    pub = []
    for ip in ips:
        try:
            if ipaddress.ip_address(ip).is_global:
                pub.append(ip)
        except Exception:
            pass
    out = {}
    if not pub:
        return out
    try:
        payload = [{"query": ip, "fields": "status,query,as,isp,country"} for ip in pub[:100]]
        rows = http_post_json("http://ip-api.com/batch?lang=zh-CN", payload)
        for row in rows:
            if row.get("status") != "success":
                continue
            asn = None
            m = re.match(r"AS(\d+)", row.get("as") or "")
            if m:
                asn = int(m.group(1))
            country = COUNTRY_NORM.get(row.get("country"), row.get("country"))
            if row["query"].startswith("11."):
                country = "保留地址"  # 11/8 名义归美国防部，国内骨干常借用做内部地址
            out[row["query"]] = {"asn": asn, "isp": row.get("isp"), "country": country}
    except Exception:
        pass
    return out


def classify_route(hops):
    """根据逐跳 ASN（网段兜底）判定线路，返回 (主线路, 全部线路列表)。"""
    lines = []
    for h in hops:
        line = None
        asn = h.get("asn")
        if asn in ASN_LINES:
            line = ASN_LINES[asn]
        elif h.get("ip"):
            for prefix, name in PREFIX_LINES:
                if h["ip"].startswith(prefix):
                    line = name
                    break
        if line and line not in lines:
            lines.append(line)
    if not lines:
        return "未识别", lines
    # 电信 CN2 与 163 混合 = GT；只有 CN2 = GIA（疑似，需全程核对）
    if "电信CN2" in lines and "电信163" in lines:
        primary = "电信CN2 GT"
    elif lines == ["电信CN2"]:
        primary = "电信CN2 GIA"
    else:
        # 精品线路优先展示
        for pref in ["电信CN2", "联通9929", "移动CMIN2", "移动CMI", "联通4837", "电信163", "移动骨干"]:
            if pref in lines:
                primary = pref
                break
        else:
            primary = lines[0]
    return primary, lines


def fetch_page(url, timeout=15):
    """抓页面返回 (状态码, 最终URL, 正文前2MB)。HTTP 错误也返回状态码。"""
    req = urllib.request.Request(url, headers={"User-Agent": BROWSER_UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.geturl(), r.read(2_000_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            body = e.read(500_000).decode("utf-8", "replace")
        except Exception:
            body = ""
        return e.code, url, body
    except Exception:
        return None, url, ""


def _region_of(body):
    m = re.search(r'"(?:country|region)"\s*:\s*"([A-Za-z]{2})"', body)
    return m.group(1).upper() if m else None


def parse_unlock(service, status, url, body):
    """解锁初筛判定：yes / no / partial / unknown，附地区。"""
    low = body.lower()
    region = _region_of(body)
    if service == "ChatGPT" and ("unsupported_country" in low or
                                  "not available in your country" in low):
        return {"service": service, "status": "no", "region": region}
    if service == "TikTok" and "tiktok is not available" in low:
        return {"service": service, "status": "no", "region": region}
    if service == "Disney+" and ("not available in your region" in low or
                                  "/unavailable" in url):
        return {"service": service, "status": "no", "region": region}
    if service == "Netflix":
        if status == 403:
            return {"service": service, "status": "no", "region": region}
        if status == 404:
            return {"service": service, "status": "partial", "region": region,
                    "note": "该片不可看，可能仅自制剧"}
    if status == 200 and region:
        return {"service": service, "status": "yes", "region": region}
    if status == 200:
        return {"service": service, "status": "unknown", "region": region,
                "note": "页面可达但没识别到地区"}
    return {"service": service, "status": "unknown", "region": region,
            "note": f"HTTP {status}" if status else "请求失败"}


def unlock_checks():
    out = []
    for service, url in UNLOCK_TARGETS:
        status, final_url, body = fetch_page(url)
        out.append(parse_unlock(service, status, final_url, body))
    return out


# 商家宣称关键词 -> 期望线路（按顺序匹配，先长后短）
CLAIMED_RULES = [
    ("CN2 GIA", "电信CN2 GIA"), ("CN2 GT", "电信CN2 GT"), ("CN2", "电信CN2"),
    ("CMIN2", "移动CMIN2"), ("9929", "联通9929"), ("4837", "联通4837"),
    ("CMI", "移动CMI"), ("163", "电信163"),
]


def claimed_expected(claimed):
    if not claimed:
        return None
    up = claimed.upper()
    for key, line in CLAIMED_RULES:
        if key in up:
            return line
    return None


def check_claimed(claimed, routes):
    """商家宣称 vs 实测：每运营商一条，match True/False/None(测不出)。"""
    expected = claimed_expected(claimed)
    if not expected:
        return []
    out, seen = [], set()
    for r in routes:
        if r["carrier"] in seen:
            continue
        seen.add(r["carrier"])
        actual = r.get("line") or "未识别"
        if actual in ("未识别", "未追踪"):
            match = None
        elif expected == "电信CN2":
            match = actual.startswith("电信CN2")
        else:
            match = actual == expected
        out.append({"carrier": r["carrier"], "claimed": claimed,
                    "expected": expected, "actual": actual, "match": match})
    return out


# 去程：国内三网探针 ASN（Globalping 按 ASN 选探针）
FORWARD_CARRIERS = [("电信", 4134), ("联通", 4837), ("移动", 9808)]
GLOBALPING_API = "https://api.globalping.io/v1/measurements"


def parse_forward_result(carrier, entry):
    """把 Globalping 一条 traceroute 结果转成与回程相同的结构。"""
    probe = entry.get("probe") or {}
    result = entry.get("result") or {}
    hops = parse_traceroute(result.get("rawOutput") or "")
    return {
        "carrier": carrier,
        "city": probe.get("city"),
        "network": probe.get("network"),
        "probe_asn": probe.get("asn"),
        "status": result.get("status"),
        "hops": hops,
        "line": "未识别",
        "lines": [],
    }


def forward_checks(ip, timeout=75):
    """用 Globalping 国内三网探针 traceroute 到本机 IP，测去程线路。

    注意：这会把 VPS 的公网 IP 发给 Globalping。--no-forward 可关闭。
    """
    if not ip:
        return []
    pending = {}   # measurement id -> carrier
    for carrier, asn in FORWARD_CARRIERS:
        try:
            resp = http_post_json(GLOBALPING_API, {
                "type": "traceroute", "target": ip,
                "locations": [{"country": "CN", "asn": asn}], "limit": 2,
            }, timeout=20)
            if resp.get("id"):
                pending[resp["id"]] = carrier
        except Exception:
            pass
    results = {}
    deadline = time.time() + timeout
    while pending and time.time() < deadline:
        for mid, carrier in list(pending.items()):
            try:
                data = json.loads(http_get(f"{GLOBALPING_API}/{mid}", timeout=15))
            except Exception:
                continue
            entries = data.get("results") or []
            if entries:
                results[carrier] = [parse_forward_result(carrier, e) for e in entries]
            if data.get("status") == "finished":
                del pending[mid]
        if pending:
            time.sleep(3)
    out = []
    for carrier, _asn in FORWARD_CARRIERS:
        candidates = results.get(carrier) or []
        # 挑逐跳最完整的一条；只有 1-2 跳就到目标的探针多半位置标注有误
        entry = max(candidates,
                    key=lambda e: sum(1 for h in e["hops"] if h.get("ip")),
                    default=None)
        if entry and sum(1 for h in entry["hops"] if h.get("ip")) <= 2:
            entry["status"] = "probe-suspect"
        if not entry:
            entry = {"carrier": carrier, "city": None, "network": None,
                     "probe_asn": None, "status": "timeout", "hops": [],
                     "line": "未识别", "lines": []}
        asn_map = asn_lookup([h["ip"] for h in entry["hops"] if h.get("ip")])
        for h in entry["hops"]:
            meta = asn_map.get(h.get("ip") or "", {})
            h["asn"] = meta.get("asn")
            h["isp"] = meta.get("isp")
            h["country"] = meta.get("country")
        entry["line"], entry["lines"] = classify_route(entry["hops"])
        out.append(entry)
    return out


def mask_ip(ip):
    if ip and "." in ip:
        parts = ip.split(".")
        return ".".join(parts[:3] + ["*"])
    return ip


def run(args):
    started = time.time()
    ip4 = public_ip(v6=False)
    ip6 = public_ip(v6=True)
    info = ip_info(ip4)
    if args.mask_ip and info.get("query"):
        info["query"] = mask_ip(info["query"])
    report = {
        "version": VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "hostname": platform.node(),
        "os": f"{platform.system()} {platform.release()} {platform.machine()}",
        "ipv4": mask_ip(ip4) if args.mask_ip else ip4,
        "ipv6": ip6,
        "ip_info": info,
        "ip_type": ip_type(info),
        "dnsbl": dnsbl_check(ip4) if ip4 else {},
        "port25_open": port25_check(),
        "unlock": [] if args.no_unlock else unlock_checks(),
        "claimed": args.claimed,
        "routes": [],
        "forward_routes": [],
    }
    targets = TARGETS_DEFAULT + (TARGETS_FULL_EXTRA if args.full else [])

    def check_target(t):
        entry = dict(t)
        entry["ping"] = ping_stats(t["ip"], count=args.ping_count)
        if args.no_trace:
            entry["hops"] = []
            entry["line"] = "未追踪"
            entry["lines"] = []
        else:
            hops, err = traceroute(t["ip"])
            asn_map = asn_lookup([h["ip"] for h in hops if h.get("ip")])
            for h in hops:
                meta = asn_map.get(h.get("ip") or "", {})
                h["asn"] = meta.get("asn")
                h["isp"] = meta.get("isp")
                h["country"] = meta.get("country")
            entry["hops"] = hops
            entry["trace_error"] = err
            entry["line"], entry["lines"] = classify_route(hops)
        return entry

    with ThreadPoolExecutor(max_workers=6) as pool:
        report["routes"] = list(pool.map(check_target, targets))
    for t, entry in zip(targets, report["routes"]):
        avg = entry["ping"].get("avg_ms")
        print(f"[{t['carrier']}·{t['city']}] {entry['line']} "
              f"延迟 {f'{avg}ms' if avg is not None else '无响应'} "
              f"丢包 {entry['ping'].get('loss_pct')}%",
              file=sys.stderr)

    # 一句话结论：每运营商取第一个目标
    parts, seen = [], set()
    for r in report["routes"]:
        if r["carrier"] in seen:
            continue
        seen.add(r["carrier"])
        parts.append(f"{r['carrier']}回程 {r['line']}")
    if not args.no_forward:
        report["forward_routes"] = forward_checks(ip4)
        for f in report["forward_routes"]:
            print(f"[去程·{f['carrier']}] {f['line']}"
                  f"（探针 {f.get('city') or '?'} {f.get('network') or ''}）",
                  file=sys.stderr)
    report["claimed_check"] = check_claimed(args.claimed, report["routes"])
    loc = " ".join(x for x in [info.get("country"), info.get("city")] if x)
    conclusion = f"{loc} {report['ip_type']} IP；" + "，".join(parts) + "。"
    fwd = [f"{f['carrier']}去程 {f['line']}" for f in report["forward_routes"]
           if f["line"] != "未识别"]
    if fwd:
        conclusion += "，".join(fwd) + "。"
    yes = [u["service"] for u in report["unlock"] if u["status"] == "yes"]
    if yes:
        conclusion += "解锁：" + "/".join(yes) + "。"
    mism = [c for c in report["claimed_check"] if c["match"] is False]
    if mism:
        conclusion += (f"商家宣称 {args.claimed}，"
                       + "、".join(f"{c['carrier']}实测{c['actual']}" for c in mism)
                       + "，不符。")
    report["conclusion"] = conclusion.strip()
    report["duration_sec"] = round(time.time() - started, 1)
    return report


def main():
    ap = argparse.ArgumentParser(description="VPS IP 线路检测")
    ap.add_argument("--server", help="报告服务器地址，如 https://example.com")
    ap.add_argument("--full", action="store_true", help="测 6 个三网目标")
    ap.add_argument("--mask-ip", action="store_true", help="报告里打码 IPv4 末段")
    ap.add_argument("--no-trace", action="store_true", help="只测 IP 属性和延迟，不追踪路由")
    ap.add_argument("--no-unlock", action="store_true", help="跳过流媒体/AI 解锁检测")
    ap.add_argument("--claimed", help='商家宣称线路，如 "CN2 GIA" / 9929 / CMIN2')
    ap.add_argument("--no-forward", action="store_true",
                    help="跳过去程检测（去程会把公网 IP 发给 Globalping 探针）")
    ap.add_argument("--ping-count", type=int, default=5)
    ap.add_argument("--out", help="把 JSON 报告写到文件")
    args = ap.parse_args()

    report = run(args)
    print(report["conclusion"], file=sys.stderr)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
    if args.server:
        url = args.server.rstrip("/") + "/api/reports"
        resp = http_post_json(url, report, timeout=20)
        print(resp.get("url") or resp)
    elif not args.out:
        print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
