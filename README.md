# VPS IP 线路检测（脚本 + 网页报告）

在 VPS 上跑一条命令，检测 IP 属性、三网回程线路和延迟丢包，生成可分享的网页报告。

## 组成

- `agent.py`：检测脚本，只用 Python 标准库；回程追踪依赖系统 `traceroute` / `tracepath` / `mtr` 任一工具。
- `server.py`：报告服务，只用 Python 标准库，SQLite 存报告；同时托管 `agent.py` 下载。
- `test_agent.py`：线路判定与路由解析的单元测试。

## 部署报告服务

本机试跑：

```bash
python3 server.py --host 127.0.0.1 --port 8080
```

Docker：

```bash
docker compose up -d
```

正式部署建议放在反向代理（nginx / Caddy / Cloudflare Tunnel）后面，并设置对外地址：

```bash
PUBLIC_URL=https://ip.example.com python3 server.py --host 127.0.0.1 --port 8080
```

systemd 示例：

```ini
[Unit]
Description=VPS IP Check
After=network.target

[Service]
WorkingDirectory=/opt/vps-ip-check
Environment=PUBLIC_URL=https://ip.example.com
ExecStart=/usr/bin/python3 server.py --host 127.0.0.1 --port 8080
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

## 在 VPS 上检测

Debian/Ubuntu 先装依赖：

```bash
apt-get update && apt-get install -y python3 traceroute iputils-ping curl
```

运行（把域名换成你的报告服务地址）：

```bash
curl -fsSL https://ip.example.com/agent.py -o /tmp/vps-ip-check.py
python3 /tmp/vps-ip-check.py --server https://ip.example.com
```

选项：

- `--full`：测 6 个三网目标（默认上海电信 / 北京联通 / 广东移动 3 个）
- `--mask-ip`：报告里打码 IPv4 末段
- `--no-trace`：只测 IP 属性和延迟
- `--no-unlock`：跳过流媒体 / AI 解锁检测
- `--no-forward`：跳过去程检测（去程会把公网 IP 发给 Globalping 国内探针）
- `--claimed "CN2 GIA"`：商家宣称线路与实测自动对照（也支持 9929 / CMIN2 / 4837 / CMI / 163）
- 不加 `--server`：本地输出 JSON；加 `--out report.json` 存文件

晚高峰定时复测（每天 21:00，报告页自动对比同 IP 历史）：

```bash
crontab -e
0 21 * * * python3 /tmp/vps-ip-check.py --server https://ip.example.com >> /var/log/vps-ip-check.log 2>&1
```

## 检测内容

- IP 属性：IPv4/IPv6、ASN、ISP、归属地、机房/家宽/移动、代理标记（ip-api 免费接口）
- 黑名单：Spamhaus / SpamCop / SORBS 三个 DNSBL
- 25 端口出站是否可用
- 三网回程：逐跳路由 + ASN 线路判定
  - 电信：AS4809 CN2（全程 GIA，与 AS4134 混合为 GT）、AS4134 163
  - 联通：AS9929 精品网、AS4837 普通
  - 移动：AS58807 CMIN2、AS58453 CMI、AS9808 骨干
  - ASN 缺失时用 59.43 / 202.97 / 218.105 / 219.158 / 223.120 等网段兜底
- 每个目标的延迟与丢包（ping 5 次）
- 三网去程：Globalping 国内电信（AS4134）/ 联通（AS4837）/ 移动（AS9808）探针 traceroute 到本机，同样做 ASN 线路判定；探针城市/网络会在报告里标明，不代表所有地区
- 流媒体 / AI 解锁初筛：Netflix、Disney+、TikTok、ChatGPT（状态 + 地区，测不出时标 unknown，不硬判）
- 商家宣称线路 vs 实测对照
- 同 IP 历史报告对比、1200×630 分享图（SVG，可下载，带 og:image）

## 注意

- 线路判定是线索不是定论：某一跳无回复不等于丢包，判定以 ASN 序列为主。
- 单次结果不代表晚高峰，建议 20:00–23:00 复测对比。
- 报告链接为 12 位随机地址；不想公开 IP 时用 `--mask-ip`，且不要公开传播链接。
- 上传接口有限速（每 IP 每小时 30 份）和大小上限（512KB）。
- ip-api 免费接口仅限非商用、HTTP；正式对外运营需换付费数据源或自建库。
