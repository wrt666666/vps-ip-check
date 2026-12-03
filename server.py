#!/usr/bin/env python3
"""VPS IP 线路检测 - 网页报告服务（Python 标准库，SQLite 存储）。

  python3 server.py --host 0.0.0.0 --port 8080
环境变量：
  REPORT_DB   SQLite 路径（默认 ./data/reports.db）
  PUBLIC_URL  对外地址，如 https://ip.example.com（默认按请求 Host 生成）
广告位：同目录 ads-left.html / ads-right.html 有内容时显示在页面两侧（窄屏自动隐藏），
文件不存在或为空则不显示。内容为原始 HTML，改完刷新即生效，无需重启。
"""
import argparse
import json
import os
import re
import secrets
import sqlite3
import string
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

BASE = Path(__file__).resolve().parent
DB_PATH = os.environ.get("REPORT_DB", str(BASE / "data" / "reports.db"))
PUBLIC_URL = os.environ.get("PUBLIC_URL", "").rstrip("/")
MAX_BODY = 512 * 1024
RATE_LIMIT = 30          # 每 IP 每小时最多上传次数
_rate = {}               # ip -> [timestamps]


def db():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS reports "
        "(id TEXT PRIMARY KEY, created_at INTEGER, data TEXT)"
    )
    return conn


def new_id():
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(12))


def share_svg(data):
    """生成 1200x630 分享图（SVG）。"""
    def wrap(text, width=30):
        lines, cur = [], ""
        for ch in str(text or ""):
            cur += ch
            if len(cur) >= width:
                lines.append(cur)
                cur = ""
        if cur:
            lines.append(cur)
        return lines[:3]

    rows = []
    y = 300
    seen = set()
    for r in data.get("routes") or []:
        if r.get("carrier") in seen:
            continue
        seen.add(r.get("carrier"))
        ping = r.get("ping") or {}
        rows.append(
            f'<text x="70" y="{y}" font-size="34" fill="#222">'
            f'{xml_escape(str(r.get("carrier", "")))}回程 {xml_escape(str(r.get("line", "")))}'
            f'　{ping.get("avg_ms") if ping.get("avg_ms") is not None else "—"}ms'
            f' 丢包{ping.get("loss_pct") if ping.get("loss_pct") is not None else "—"}%</text>')
        y += 56
    yes = [u.get("service") for u in data.get("unlock") or [] if u.get("status") == "yes"]
    unlock_line = ("解锁：" + " / ".join(yes)) if yes else ""
    concl = "".join(
        f'<text x="70" y="{150 + i * 48}" font-size="38" font-weight="bold" fill="#111">'
        f'{xml_escape(line)}</text>'
        for i, line in enumerate(wrap(data.get("conclusion"))))
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630">
<rect width="1200" height="630" fill="#f7f9fc"/>
<rect width="1200" height="90" fill="#1f6feb"/>
<text x="70" y="60" font-size="40" font-weight="bold" fill="#fff">VPS IP 线路检测报告</text>
{concl}
{''.join(rows)}
<text x="70" y="{y + 10}" font-size="32" fill="#1a9e4b">{xml_escape(unlock_line)}</text>
<text x="70" y="590" font-size="26" fill="#888">{xml_escape(str(data.get("ipv4") or ""))} · {xml_escape(str(data.get("created_at") or "")[:19])}</text>
</svg>'''


def history_for(conn, rid, data, limit=10):
    """同 IPv4 的历史报告摘要（不含当前这份），最新在前。"""
    ip = data.get("ipv4")
    if not ip:
        return []
    rows = conn.execute(
        "SELECT id, data FROM reports WHERE id != ? ORDER BY created_at DESC LIMIT 200",
        (rid,)).fetchall()
    out = []
    for hid, raw in rows:
        try:
            d = json.loads(raw)
        except Exception:
            continue
        if d.get("ipv4") != ip:
            continue
        out.append({
            "id": hid,
            "created_at": d.get("created_at"),
            "conclusion": d.get("conclusion"),
            "routes": [{"carrier": r.get("carrier"), "line": r.get("line"),
                        "avg_ms": (r.get("ping") or {}).get("avg_ms"),
                        "loss_pct": (r.get("ping") or {}).get("loss_pct")}
                       for r in d.get("routes") or []],
        })
        if len(out) >= limit:
            break
    return out


def rate_ok(ip):
    now = time.time()
    hits = [t for t in _rate.get(ip, []) if now - t < 3600]
    if len(hits) >= RATE_LIMIT:
        _rate[ip] = hits
        return False
    hits.append(now)
    _rate[ip] = hits
    return True


PAGE = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>__TITLE__</title>
<style>
:root{color-scheme:light dark}
body{font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;
 margin:0 auto;max-width:880px;padding:24px 16px 64px;line-height:1.6}
h1{font-size:22px} h2{font-size:17px;margin-top:28px}
.card{border:1px solid #8884;border-radius:12px;padding:16px;margin:12px 0}
.conclusion{font-size:18px;font-weight:600}
code,pre{font-family:ui-monospace,Menlo,Consolas,monospace}
pre{background:#8882;border-radius:8px;padding:12px;overflow-x:auto;white-space:pre-wrap;word-break:break-all}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{border-bottom:1px solid #8883;padding:8px 6px;text-align:left;vertical-align:top}
.tag{display:inline-block;border:1px solid #8886;border-radius:999px;padding:0 10px;font-size:13px}
.good{color:#1a9e4b}.bad{color:#d33}.muted{opacity:.65;font-size:13px}
details{margin:6px 0} summary{cursor:pointer}
.kv{display:grid;grid-template-columns:110px 1fr;gap:4px 12px;font-size:14px}
.rail-card{position:fixed;top:24px;width:300px;z-index:10}
.rail-card:empty{display:none}
.rail-left{left:calc(50% - 760px)} .rail-right{right:calc(50% - 760px)}
.rail-card img{max-width:100%;height:auto;display:block}
@media (max-width:1559px){.rail-card{display:none}}
</style></head><body>
<div class="rail-card rail-left">__ADS_LEFT__</div>
<div class="rail-card rail-right">__ADS_RIGHT__</div>
__BODY__</body></html>"""

HOME_BODY = """
<h1>VPS IP 线路检测</h1>
<p>在你的 VPS 上跑一条命令，自动检测 IP 属性、三网回程线路（CN2 / 9929 / CMIN2 等）和延迟丢包，生成可分享的网页报告。</p>
<div class="card">
<p><b>1. 安装依赖（Debian/Ubuntu）</b></p>
<pre>apt-get update &amp;&amp; apt-get install -y python3 traceroute iputils-ping curl</pre>
<p><b>2. 运行检测</b></p>
<pre>curl -fsSL __BASE__/agent.py -o /tmp/vps-ip-check.py &amp;&amp; python3 /tmp/vps-ip-check.py --server __BASE__</pre>
<p class="muted">跑完会输出报告链接。加 <code>--full</code> 测 13 个三网目标；加 <code>--mask-ip</code> 打码 IP 末段再分享；商家宣称某条线路时加 <code>--claimed "CN2 GIA"</code> 自动对照实测。报告链接为随机地址，请勿公开传播不想公开的 IP。</p>
<p><b>3. 晚高峰定时复测（可选）</b></p>
<pre>crontab -e
# 每天 21:00 自动复测，报告页会自动对比同 IP 的历史结果
0 21 * * * python3 /tmp/vps-ip-check.py --server __BASE__ &gt;&gt; /var/log/vps-ip-check.log 2&gt;&amp;1</pre>
</div>
<p class="muted">说明：线路判定基于回程逐跳 ASN，网段仅作兜底线索；单次结果不代表晚高峰表现，建议 20:00–23:00 复测对比。</p>
"""

REPORT_BODY = """
<h1>VPS IP 线路检测报告</h1>
<div id="app">加载中…</div>
<script>
const id = location.pathname.split('/').pop();
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const NORM_C = {'中華人民共和國':'中国','中华人民共和国':'中国','China':'中国','美國':'美国',
  'United States':'美国','USA':'美国','Hong Kong':'香港','Japan':'日本','Singapore':'新加坡',
  '韓國':'韩国','South Korea':'韩国','臺灣':'台湾','Taiwan':'台湾','英國':'英国',
  'United Kingdom':'英国','德國':'德国','Germany':'德国','荷蘭':'荷兰','Netherlands':'荷兰',
  '法國':'法国','France':'法国','俄羅斯':'俄罗斯','Russia':'俄罗斯','India':'印度',
  '澳大利亞':'澳大利亚','Australia':'澳大利亚','Canada':'加拿大','South Africa':'南非'};
const normC = h => (h.ip && h.ip.startsWith('11.')) ? '保留地址' : (NORM_C[h.country] || h.country || '');
fetch('/api/reports/' + id).then(r => r.json()).then(d => {
  if (d.error) { document.getElementById('app').textContent = '报告不存在'; return; }
  const info = d.ip_info || {};
  const bl = Object.entries(d.dnsbl || {}).map(([k,v]) =>
    esc(k) + '：' + (v === true ? '<span class="bad">已上榜</span>' : v === false ? '<span class="good">未上榜</span>' : '查不了')).join('；') || '无';
  let routes = '';
  for (const r of d.routes || []) {
    const hops = (r.hops || []).map(h =>
      `<tr><td>${h.hop}</td><td>${esc(h.ip || '*')}</td><td>${h.asn ? 'AS' + h.asn : ''}</td>` +
      `<td>${esc(h.isp || '')} ${esc(normC(h))}</td><td>${h.ms ?? ''}</td></tr>`).join('');
    routes += `<tr><td>${esc(r.carrier)}·${esc(r.city)}<br><span class="muted">${esc(r.ip)}</span></td>
      <td><span class="tag">${esc(r.line)}</span>${r.lines && r.lines.length > 1 ? '<br><span class="muted">' + esc(r.lines.join(' → ')) + '</span>' : ''}</td>
      <td>${r.ping?.avg_ms ?? '—'} ms<br><span class="muted">丢包 ${r.ping?.loss_pct ?? '—'}%</span></td>
      <td>${hops ? `<details><summary>${r.hops.length} 跳</summary><table><tr><th>#</th><th>IP</th><th>ASN</th><th>归属</th><th>ms</th></tr>${hops}</table></details>` : esc(r.trace_error || '无追踪数据')}</td></tr>`;
  }
  let forward = '';
  for (const r of d.forward_routes || []) {
    const hops = (r.hops || []).map(h =>
      `<tr><td>${h.hop}</td><td>${esc(h.ip || '*')}</td><td>${h.asn ? 'AS' + h.asn : ''}</td>` +
      `<td>${esc(h.isp || '')} ${esc(normC(h))}</td><td>${h.ms ?? ''}</td></tr>`).join('');
    forward += `<tr><td>${esc(r.carrier)}<br><span class="muted">${esc(r.city || '')} ${esc(r.network || '')}</span></td>
      <td><span class="tag">${esc(r.line)}</span>${r.lines && r.lines.length > 1 ? '<br><span class="muted">' + esc(r.lines.join(' → ')) + '</span>' : ''}</td>
      <td>${hops ? `<details><summary>${r.hops.length} 跳</summary><table><tr><th>#</th><th>IP</th><th>ASN</th><th>归属</th><th>ms</th></tr>${hops}</table></details>` : esc(r.status || '无数据')}</td></tr>`;
  }
  const TRANSIT = {6453:'Tata', 3257:'GTT', 31713:'GTT', 3356:'Lumen', 174:'Cogent',
    1299:'Arelion', 2914:'NTT', 3491:'PCCW', 6939:'Hurricane Electric', 6461:'Zayo',
    5511:'Orange', 3320:'Deutsche Telekom', 6762:'Sparkle', 12956:'Telefonica'};
  function detourRow(label, r, finalMs) {
    const known = (r.hops || []).filter(h => h.ip && h.ms != null);
    let jump = null;
    for (let i = 1; i < known.length; i++) {
      const diff = known[i].ms - known[i-1].ms;
      if (diff > 60 && (!jump || diff > jump.diff)) jump = {diff, from: known[i-1], to: known[i]};
    }
    const transit = [...new Set((r.hops || []).map(h => TRANSIT[h.asn]).filter(Boolean))];
    const countries = [];
    for (const h of r.hops || []) {
      const c = normC(h); if (c && c !== '保留地址' && countries[countries.length-1] !== c) countries.push(c);
    }
    const grade = finalMs == null ? '<span class="muted">测不出</span>'
      : finalMs >= 250 ? '<span class="bad">严重绕路</span>'
      : finalMs >= 150 ? '<span class="bad">明显偏高</span>'
      : finalMs >= 100 ? '略高' : '<span class="good">正常</span>';
    const parts = [];
    if (jump) parts.push(`最大跳变：第${jump.from.hop}跳 ${esc(jump.from.ip)}（${esc(jump.from.isp || '')} ${esc(normC(jump.from))}）${jump.from.ms}ms → 第${jump.to.hop}跳 ${esc(jump.to.ip)}（${esc(jump.to.isp || '')} ${esc(normC(jump.to))}）${jump.to.ms}ms，单段 +${Math.round(jump.diff)}ms`);
    if (transit.length) parts.push('经国际转接：' + transit.join('、'));
    if (countries.length > 1) parts.push('途经：' + countries.join(' → '));
    if (!parts.length) parts.push('未见明显跳变或国际转接');
    return `<tr><td>${esc(label)}<br><span class="muted">${esc(r.line || '')}</span></td>
      <td>${grade}</td><td>${finalMs != null ? Math.round(finalMs) + ' ms' : '—'}</td>
      <td>${parts.join('<br>')}</td></tr>`;
  }
  let detour = '';
  for (const r of d.routes || []) {
    const known = (r.hops || []).filter(h => h.ip && h.ms != null);
    detour += detourRow('回程 ' + r.carrier + '·' + r.city, r,
      r.ping?.avg_ms ?? (known.length ? known[known.length-1].ms : null));
  }
  for (const r of d.forward_routes || []) {
    const known = (r.hops || []).filter(h => h.ip && h.ms != null);
    detour += detourRow('去程 ' + r.carrier + '（探针 ' + (r.city || '?') + '）', r,
      known.length ? known[known.length-1].ms : null);
  }
  const unlockLabel = {yes:'<span class="good">解锁</span>', no:'<span class="bad">未解锁</span>',
    partial:'<span>部分解锁</span>', unknown:'<span class="muted">测不出</span>'};
  const unlock = (d.unlock || []).map(u =>
    `<tr><td>${esc(u.service)}</td><td>${unlockLabel[u.status] || esc(u.status)}</td>` +
    `<td>${esc(u.region || '')}</td><td class="muted">${esc(u.note || '')}</td></tr>`).join('');
  const claimed = (d.claimed_check || []).map(c =>
    `<tr><td>${esc(c.carrier)}</td><td>${esc(c.claimed)}</td><td>${esc(c.actual)}</td>` +
    `<td>${c.match === true ? '<span class="good">相符</span>' : c.match === false ? '<span class="bad">不符</span>' : '<span class="muted">测不出</span>'}</td></tr>`).join('');
  document.getElementById('app').innerHTML = `
    <div class="card conclusion">${esc(d.conclusion || '')}</div>
    <h2>IP 属性</h2>
    <div class="card kv">
      <span>IPv4</span><span>${esc(d.ipv4 || '无')}</span>
      <span>IPv6</span><span>${esc(d.ipv6 || '无')}</span>
      <span>归属地</span><span>${esc([info.country, info.regionName, info.city].filter(Boolean).join(' '))}</span>
      <span>ASN / ISP</span><span>${esc(info.as || '')} ${esc(info.isp || '')}</span>
      <span>IP 类型</span><span>${esc(d.ip_type || '')}${info.proxy ? '（代理/VPN 标记）' : ''}</span>
      <span>黑名单</span><span>${bl}</span>
      <span>25 端口</span><span>${d.port25_open ? '可出站' : '不可出站/被封'}</span>
      <span>检测时间</span><span>${esc(d.created_at || '')}（耗时 ${d.duration_sec ?? '—'} 秒）</span>
    </div>
    <h2>三网回程</h2>
    <div class="card"><table>
      <tr><th>目标</th><th>线路判定</th><th>延迟</th><th>逐跳路由</th></tr>${routes}
    </table></div>
    ${forward ? `<h2>三网去程（国内探针 → 本机）</h2>
    <div class="card"><table>
      <tr><th>探针</th><th>线路判定</th><th>逐跳路由</th></tr>${forward}
    </table><p class="muted">去程由 Globalping 国内探针实测，探针所在城市/网络见左列，不代表所有地区。</p></div>` : ''}
    ${detour ? `<h2>绕路分析</h2>
    <div class="card"><table>
      <tr><th>方向</th><th>判定</th><th>末端延迟</th><th>绕路点</th></tr>${detour}
    </table><p class="muted">按逐跳延迟最大跳变、国际转接商（Tata/GTT 等）和途经国家自动判定；末端延迟 ≥250ms 记严重绕路，150–250ms 记明显偏高。单跳无回复会让跳变定位偏粗。</p></div>` : ''}
    ${unlock ? `<h2>流媒体 / AI 解锁（初筛）</h2><div class="card"><table>
      <tr><th>服务</th><th>状态</th><th>地区</th><th></th></tr>${unlock}</table></div>` : ''}
    ${claimed ? `<h2>商家宣称 vs 实测</h2><div class="card"><table>
      <tr><th>运营商</th><th>宣称</th><th>实测</th><th>结果</th></tr>${claimed}</table></div>` : ''}
    <h2>历史对比</h2>
    <div class="card" id="history">加载中…</div>
    <h2>分享图</h2>
    <div class="card"><img src="/r/${id}/share.svg" alt="分享图" style="max-width:100%">
    <p><a href="/r/${id}/share.svg" download="vps-ip-check-${id}.svg">下载分享图</a></p></div>
    <p class="muted">判定基于逐跳 ASN；某一跳无回复不等于丢包。单次结果不代表晚高峰，建议 20:00–23:00 复测。</p>`;
  fetch('/api/reports/' + id + '/history').then(r => r.json()).then(h => {
    const el = document.getElementById('history');
    if (!h.length) { el.textContent = '暂无同 IP 的历史报告。晚高峰再测一次，这里会自动对比。'; return; }
    el.innerHTML = '<table><tr><th>时间</th><th>线路 / 延迟</th><th>报告</th></tr>' + h.map(x =>
      `<tr><td>${esc((x.created_at || '').slice(0, 19).replace('T', ' '))}</td>` +
      `<td>${x.routes.map(r => esc(r.carrier) + ' ' + esc(r.line) + ' ' + (r.avg_ms ?? '—') + 'ms').join('<br>')}</td>` +
      `<td><a href="/r/${x.id}">查看</a></td></tr>`).join('') + '</table>';
  }).catch(() => { document.getElementById('history').textContent = '历史加载失败'; });
}).catch(() => { document.getElementById('app').textContent = '加载失败'; });
</script>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "VpsIpCheck/0.1"

    def log_message(self, fmt, *args):
        pass

    def base_url(self):
        if PUBLIC_URL:
            return PUBLIC_URL
        proto = self.headers.get("X-Forwarded-Proto", "http")
        return f"{proto}://{self.headers.get('Host', 'localhost')}"

    def send_body(self, code, body, ctype="text/html; charset=utf-8"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def render_page(self, title, body):
        def ad(name):
            f = BASE / name
            return f.read_text(encoding="utf-8") if f.exists() else ""
        return (PAGE.replace("__TITLE__", title)
                .replace("__ADS_LEFT__", ad("ads-left.html"))
                .replace("__ADS_RIGHT__", ad("ads-right.html"))
                .replace("__BODY__", body))

    def send_json(self, code, obj):
        self.send_body(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            body = HOME_BODY.replace("__BASE__", self.base_url())
            self.send_body(200, self.render_page("VPS IP 线路检测", body))
        elif path == "/agent.py":
            agent = BASE / "agent.py"
            if agent.exists():
                self.send_body(200, agent.read_bytes(), "text/x-python; charset=utf-8")
            else:
                self.send_json(404, {"error": "agent not found"})
        elif path == "/healthz":
            self.send_json(200, {"ok": True})
        elif m := re.fullmatch(r"/r/([A-Za-z0-9]{12})", path):
            page = self.render_page("检测报告", REPORT_BODY)
            og = (f'<meta property="og:title" content="VPS IP 线路检测报告">'
                  f'<meta property="og:image" content="{self.base_url()}/r/{m.group(1)}/share.svg">')
            self.send_body(200, page.replace("</title>", "</title>" + og))
        elif m := re.fullmatch(r"/r/([A-Za-z0-9]{12})/share\.svg", path):
            conn = db()
            row = conn.execute("SELECT data FROM reports WHERE id=?", (m.group(1),)).fetchone()
            conn.close()
            if not row:
                self.send_json(404, {"error": "not found"})
            else:
                self.send_body(200, share_svg(json.loads(row[0])),
                               "image/svg+xml; charset=utf-8")
        elif m := re.fullmatch(r"/api/reports/([A-Za-z0-9]{12})/history", path):
            conn = db()
            row = conn.execute("SELECT data FROM reports WHERE id=?", (m.group(1),)).fetchone()
            if not row:
                conn.close()
                self.send_json(404, {"error": "not found"})
            else:
                hist = history_for(conn, m.group(1), json.loads(row[0]))
                conn.close()
                self.send_json(200, hist)
        elif m := re.fullmatch(r"/api/reports/([A-Za-z0-9]{12})", path):
            conn = db()
            row = conn.execute("SELECT data FROM reports WHERE id=?", (m.group(1),)).fetchone()
            conn.close()
            if not row:
                self.send_json(404, {"error": "not found"})
            else:
                self.send_body(200, row[0], "application/json; charset=utf-8")
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        if self.path.split("?")[0] != "/api/reports":
            self.send_json(404, {"error": "not found"})
            return
        client = self.headers.get("X-Forwarded-For", self.client_address[0]).split(",")[0].strip()
        if not rate_ok(client):
            self.send_json(429, {"error": "too many reports, try later"})
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY:
            self.send_json(413, {"error": "body too large"})
            return
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw)
            assert isinstance(data, dict)
            assert isinstance(data.get("routes"), list)
            assert isinstance(data.get("conclusion"), str)
        except Exception:
            self.send_json(400, {"error": "invalid report json"})
            return
        rid = new_id()
        conn = db()
        conn.execute("INSERT INTO reports VALUES (?,?,?)",
                     (rid, int(time.time()), json.dumps(data, ensure_ascii=False)))
        conn.commit()
        conn.close()
        self.send_json(201, {"id": rid, "url": f"{self.base_url()}/r/{rid}"})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    args = ap.parse_args()
    db().close()
    print(f"listening on http://{args.host}:{args.port}  db={DB_PATH}")
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
