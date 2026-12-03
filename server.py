#!/usr/bin/env python3
"""VPS IP 线路检测 - 网页报告服务（Python 标准库，SQLite 存储）。

  python3 server.py --host 0.0.0.0 --port 8080
环境变量：
  REPORT_DB   SQLite 路径（默认 ./data/reports.db）
  PUBLIC_URL  对外地址，如 https://ip.example.com（默认按请求 Host 生成）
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
</style></head><body>__BODY__</body></html>"""

HOME_BODY = """
<h1>VPS IP 线路检测</h1>
<p>在你的 VPS 上跑一条命令，自动检测 IP 属性、三网回程线路（CN2 / 9929 / CMIN2 等）和延迟丢包，生成可分享的网页报告。</p>
<div class="card">
<p><b>1. 安装依赖（Debian/Ubuntu）</b></p>
<pre>apt-get update &amp;&amp; apt-get install -y python3 traceroute iputils-ping curl</pre>
<p><b>2. 运行检测</b></p>
<pre>curl -fsSL __BASE__/agent.py -o /tmp/vps-ip-check.py &amp;&amp; python3 /tmp/vps-ip-check.py --server __BASE__</pre>
<p class="muted">跑完会输出报告链接。加 <code>--full</code> 测 6 个三网目标；加 <code>--mask-ip</code> 打码 IP 末段再分享。报告链接为随机地址，请勿公开传播不想公开的 IP。</p>
</div>
<p class="muted">说明：线路判定基于回程逐跳 ASN，网段仅作兜底线索；单次结果不代表晚高峰表现，建议 20:00–23:00 复测对比。</p>
"""

REPORT_BODY = """
<h1>VPS IP 线路检测报告</h1>
<div id="app">加载中…</div>
<script>
const id = location.pathname.split('/').pop();
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
fetch('/api/reports/' + id).then(r => r.json()).then(d => {
  if (d.error) { document.getElementById('app').textContent = '报告不存在'; return; }
  const info = d.ip_info || {};
  const bl = Object.entries(d.dnsbl || {}).map(([k,v]) =>
    esc(k) + '：' + (v === true ? '<span class="bad">已上榜</span>' : v === false ? '<span class="good">未上榜</span>' : '查不了')).join('；') || '无';
  let routes = '';
  for (const r of d.routes || []) {
    const hops = (r.hops || []).map(h =>
      `<tr><td>${h.hop}</td><td>${esc(h.ip || '*')}</td><td>${h.asn ? 'AS' + h.asn : ''}</td>` +
      `<td>${esc(h.isp || '')} ${esc(h.country || '')}</td><td>${h.ms ?? ''}</td></tr>`).join('');
    routes += `<tr><td>${esc(r.carrier)}·${esc(r.city)}<br><span class="muted">${esc(r.ip)}</span></td>
      <td><span class="tag">${esc(r.line)}</span>${r.lines && r.lines.length > 1 ? '<br><span class="muted">' + esc(r.lines.join(' → ')) + '</span>' : ''}</td>
      <td>${r.ping?.avg_ms ?? '—'} ms<br><span class="muted">丢包 ${r.ping?.loss_pct ?? '—'}%</span></td>
      <td>${hops ? `<details><summary>${r.hops.length} 跳</summary><table><tr><th>#</th><th>IP</th><th>ASN</th><th>归属</th><th>ms</th></tr>${hops}</table></details>` : esc(r.trace_error || '无追踪数据')}</td></tr>`;
  }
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
    <p class="muted">判定基于逐跳 ASN；某一跳无回复不等于丢包。单次结果不代表晚高峰，建议 20:00–23:00 复测。</p>`;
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

    def send_json(self, code, obj):
        self.send_body(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            body = HOME_BODY.replace("__BASE__", self.base_url())
            self.send_body(200, PAGE.replace("__TITLE__", "VPS IP 线路检测").replace("__BODY__", body))
        elif path == "/agent.py":
            agent = BASE / "agent.py"
            if agent.exists():
                self.send_body(200, agent.read_bytes(), "text/x-python; charset=utf-8")
            else:
                self.send_json(404, {"error": "agent not found"})
        elif path == "/healthz":
            self.send_json(200, {"ok": True})
        elif re.fullmatch(r"/r/[A-Za-z0-9]{12}", path):
            self.send_body(200, PAGE.replace("__TITLE__", "检测报告").replace("__BODY__", REPORT_BODY))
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
