# mhguard —— 国外 IP 自动拦截 + Telegram 控制 + Web 控制台

基于 **nftables + conntrack** 的轻量防护服务：识别来源 IP，非中国段直接丢包；
异常高频 IP 按阈值自动拉黑；拦截动作实时推送到 Telegram，并在消息里带
「✅ 取消拉黑」按钮；同时提供一个单页 Web 控制台做日常管理。

零第三方依赖（纯 Python 标准库），镜像约 60MB，常驻内存 30–50MB。

---

## 功能

| 模块 | 说明 |
|---|---|
| **国外 IP 拦截** | 内置中国 IPv4 段（APNIC delegated 数据，每日刷新），非 CN 直接 `drop` |
| **阈值拉黑** | 同一 IP 在时间窗内出现 N 次连接 → 自动拉黑（默认 5 次/300 秒） |
| **Telegram 控制** | `/status /top /list /ban /unban /white /switch /geo /report` |
| **按钮操作** | 拦截通知带 inline 按钮：✅ 取消拉黑、📋 当前状态；`/switch` 面板可点开关 |
| **Web 控制台** | 仪表盘、策略开关、手动拉黑/放行、白名单、黑名单表、端口 Top、实时日志 |
| **演练模式** | dry-run：只记录判定结果，不真正丢包，方便先观察几天 |
| **白名单** | CIDR 级白名单，永远不拦（默认含回环/内网段） |
| **审计** | 每次拉黑/放行记录操作人（auto / tg / web）与时间 |

## 拦截原理

```
nft add table inet mhguard
nft add set   inet mhguard blocked { type ipv4_addr; flags timeout; }
nft add chain inet mhguard input { type filter hook input priority -15; policy accept; }
nft add rule  inet mhguard input ip saddr @blocked drop
```

拉黑 = 往 `blocked` 集合里加元素（带 timeout，到期自动解封），
因此规则数永远是 1 条，不受黑名单规模影响。

连接来源从 `/proc/net/nf_conntrack` 增量读取（host 网络命名空间），
所以**对所有端口、所有容器都生效**。其它服务也可以主动上报：

```sh
curl -X POST http://127.0.0.1:8899/api/report -d '{"ip":"1.2.3.4","port":443}'
```

## 部署

```sh
# 1. 拷到目标机
scp -r mhguard/ user@host:/opt/

# 2. 一键安装（自动生成管理令牌）
cd /opt/mhguard
sh deploy.sh
```

输出里会给 Web 地址与令牌：

```
Web 控制台 : http://<IP>:8899/?token=xxxxxxxx
```

也可以带参数首次初始化：

```sh
TG_TOKEN=123456:ABC... TG_CHAT_ID=-1001234567890 sh deploy.sh
```

### 手动 compose

```sh
cp .env.example .env      # 填 ADMIN_TOKEN / TG_TOKEN / TG_CHAT_ID
docker compose up -d
```

**必须 host 网络 + NET_ADMIN**：规则要落到宿主 INPUT 链，且要读宿主的 conntrack 表。

## Telegram Bot

在 Web 里填 Bot Token 与 Chat ID，或 `/white`、`/switch` 等指令直接在 Bot 里改。

| 指令 | 作用 |
|---|---|
| `/status` | 运行状态、阈值、CN 段数量、最近活动 |
| `/top` | 端口命中 Top |
| `/list` | 当前黑名单（最近 20 条）+ 🧹 清空按钮 |
| `/ban <ip>` / `/unban <ip>` | 手动拉黑 / 放行 |
| `/white <ip/CIDR>` | 加入白名单 |
| `/switch` | 三个开关：国外拦截 / 阈值拉黑 / dry-run |
| `/geo` | 立即刷新 CN 段 |
| `/report` | 概览数字 |

拦截通知示例：

```
🌏 已拦截 1.2.3.4
原因: 国外 IP
操作人: 自动
时长: 86400 秒
时间: 2026-12-08 15:40:12
[✅ 取消拉黑]  [📋 当前状态]
```

## 配置项

存在 `data/state.json`，Web 与 Bot 都可以改：

| 键 | 默认 | 说明 |
|---|---|---|
| `threshold` | 5 | 时间窗内命中多少次触发拉黑 |
| `window_seconds` | 300 | 滑动窗口长度 |
| `ban_seconds` | 86400 | 封禁时长，0 = 永久 |
| `block_foreign` | false | 是否直接拦截非中国 IP |
| `auto_ban` | true | 是否按阈值自动拉黑 |
| `dry_run` | false | 演练模式 |
| `watch_ports` | [] | 只监控这些端口，空 = 全部 |
| `whitelist` | 回环/内网 | CIDR 列表，永不拦截 |
| `tg_token` / `tg_chat_id` | - | Telegram 凭据 |
| `poll_seconds` | 2.0 | conntrack 轮询间隔 |

## 安全提示

- `ADMIN_TOKEN` 不设时 Web **不需要鉴权**，务必设置（deploy.sh 会自动生成随机值）。
- 白名单默认包含 `127.0.0.0/8`、`10/8`、`172.16/12`、`192.168/16`、`100.64/10`。
  如果宿主机自己有一条公网 IP 需要访问自己，记得把它加进白名单。
- 首次开启 `block_foreign` 建议先开 `dry_run` 观察半天，确认没有误伤再关掉演练模式。

## 目录

```
app.py           主程序（GeoCN / Collector / Analyzer / Blocker / Bot / Web）
web/index.html   控制台单页
Dockerfile       python:3.12-alpine + nftables
docker-compose.yml
deploy.sh        一键部署
data/            运行时状态（state.json、cn_cidr.txt、admin_token.txt）
```
