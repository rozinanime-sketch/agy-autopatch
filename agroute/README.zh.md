# agroute（`agy` 实验性路由模块）

[English](README.md) · [Русский](README.ru.md) · **中文**

位于 `agpatch.py` 旁边的轻量级 Rust 辅助模块：
1. 使用 Google 官方 **222 个 ISO 3166-1 alpha-2** 国家/地区允许列表（同时满足 `antigravity.google/docs/faq` 与 `ai.google.dev/gemini-api/docs/available-regions`）检测出口地区；
2. 自动跳过不支持的地区（`RU`、`BY`、`CN`、`HK`、`MO`、`IR`、`KP`、`SY`、`CU`、`AF`、`MM` 及任何未列入的地区）；
3. 建立本地 HTTP `CONNECT` → WebSocket 隧道，连接到**你自己部署的** Cloudflare Worker（运行在带 `locationHint: "enam"` / `"weur"` 的 `Durable Object` 中）；
4. 在 Linux/Android 上内置免 `root` 的 `fake` ClientHello 诱饵，用于绕过部分运营商对 Cloudflare 的连接冻结；
5. 提供简洁的 Tkinter 图形界面（`agroute-gui.py`，支持 **EN / RU / ZH**）。

> **使用前请务必阅读**
> - **实验性模块，不保证长期可用。** 实际效果高度**取决于你的运营商**、所在地区及网络策略。
> - **Cloudflare 服务条款（ToS）：** Cloudflare 禁止将 Workers 用作通用代理/VPN/地区绕过工具。请仅部署**你自己的**个人 Worker，切勿公开分享 `*.workers.dev` 地址与令牌，风险自负。
> - **`locationHint`（`enam` / `weur`）属于 *best-effort***，并非 Cloudflare 的硬性保证。
> - **请勿使用来历不明的免费代理：** 第三方代理可能记录你的 IP 与元数据。

---

## 工作原理

```text
agy / Antigravity IDE → 127.0.0.1:<端口> (agroute)
                        → [Linux: :8443 端口 fake ClientHello]
                        → wss://<你的-worker>.workers.dev:8443/apiws
                        → Cloudflare Durable Object (locationHint: enam / weur)
                        → Google API（仅限白名单域名与 443 端口）
```

1. `agroute` 通过 Worker 的 `/trace` 接口查询**真实外部 GeoIP**（`ipinfo.io` / `api.country.is`），而非 `client_loc`。
2. 若地区不在官方允许列表中，立即断开并尝试 `routes.txt` 中的下一个 Anycast IP。
3. 找到可用路由后启动本地代理 `127.0.0.1:<端口>`，并自动为子进程设置 `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY`。
4. **Worker 安全限制：**
   - `/apiws` 必须设置 `RELAY_TOKEN`（未设置返回 `403`，错误返回 `404`）；
   - 仅允许访问少数必要域名（`google.com`、`googleapis.com`、`gstatic.com`、`googleusercontent.com`、`ipinfo.io`、`api.country.is`、`www.cloudflare.com`）的 **443 端口**，不是开放代理。

---

## 快速开始

### 方式一 — 图形界面（Tkinter GUI）

```sh
python3 agroute/agroute-gui.py
```

1. 点击 **配置 WORKER**（会在终端运行 `setup.sh`，并在浏览器中登录免费 Cloudflare 账号）。
2. 点击 **检测路由**。
3. 点击 **启动 AGY**（或 **启动 IDE** 启动 Antigravity IDE）。

右上角可随时切换 **EN / RU / ZH**。

### 方式二 — 终端

```sh
cd agroute
./setup.sh      # 安装预编译程序（或用 cargo 构建）、生成 token.txt 并部署 Worker
agroute-run     # 通过隧道启动 agy
```

其他示例：
```sh
agroute-run -- antigravity-ide
agroute-run -- curl -sS https://ipinfo.io/json
agroute --check
agroute --json
agroute --lang zh --help
```

### `./setup.sh` 依赖
- `npx`（Node.js）
- `curl`、`openssl`
- `cargo`（Rust 1.88+）—— **仅在从源码编译时需要**（Release 压缩包已内置二进制）
- 免费的 Cloudflare 账号（无需绑卡）。

---

## 平台与 `zapret`

### Linux / Android
- 内置 `fake` 诱饵（`AGROUTE_FAKE=1`）**无需 root**（基于 `mmap` + `vmsplice` + `splice` + `IP_TTL` + `TCP_MD5SIG`）。
- `tunnel.rs` 最多重试 3 次：**第 1–2 次使用 `fake`**，**第 3 次回退为普通 TLS**（已开启 VPN 或网络纯净时自动可用）。

### Windows 与第三方 DPI 工具（`zapret`、`zapret2`、`GoodbyeDPI`）
内置 `fake.rs` 仅支持 Linux/Android。在 Windows 上（或内置 `fake` 不适合你所在网络时）：
1. 在旁边运行 **`zapret`**、**`zapret2`** 或 **`GoodbyeDPI`**。
2. 以 `AGROUTE_FAKE=0` 启动 `agroute`：
   ```sh
   AGROUTE_FAKE=0 agroute --routes ... --run -- agy
   ```

> GitHub Releases 已提供预编译的 `agroute-linux-x86_64.tar.gz` 与 `agroute-windows-x86_64.zip`。暂未内置 Windows `WinDivert` 驱动。

---

## 配置文件（`~/.config/agroute/`）

| 文件 | 用途 |
|---|---|
| `routes.txt` | 候选路由列表（每行一条，`#` 注释）：`direct`、`http://...`、`socks5h://...`、`wss://<worker>.workers.dev:8443/apiws@<edge_ip>` |
| `token.txt` | `RELAY_TOKEN` 密钥（权限 `600`，由 `setup.sh` 创建，优先级高于环境变量） |
| `pin.txt` | 可选：手动固定单个路由（代理较多时使用） |

---

## 环境变量

| 变量 | 默认值 | 说明 |
|---|---|---|
| `AGROUTE_RELAY_TOKEN` | 读取 `token.txt` | Worker 密钥 |
| `AGROUTE_FAKE` | `1`（在 `agroute-run` 中） | 开启/关闭 Linux `fake` 诱饵（`1` / `0`） |
| `AGROUTE_FAKE_SNI` | `www.google.com` | 诱饵 SNI 域名 |
| `AGROUTE_FAKE_TTL` | `12` | 诱饵 TTL（可按运营商尝试 `6`–`16`） |
| `AGROUTE_DENY` | `RU,BY,CN,HK,MO,IR,KP,SY,CU,AF,MM` | 额外排除的国家代码 |
| `AGROUTE_LANG` | 自动（`LC_ALL`/`LANG`） | 输出语言：`en`、`ru`、`zh` |
| `AGROUTE_VERBOSE` | `0` | `1` — 在 `stderr` 输出详细连接日志 |

---

## Cloudflare Free 限额（Durable Objects）

每日 **00:00 UTC** 重置：
- **请求数：** **100,000 / 天**（含 HTTP 请求**与 WebSocket 消息**）。
- **运行时长（Duration）：** **13,000 GB-s / 天**（128 MB isolate 约 28 小时活跃时间）。
- **SQLite 存储：** 5 GB（**实际使用 0 字节**，仅因免费版 Durable Objects 要求启用 SQLite 后端）。

---

## 构建与测试

```sh
cd agroute
cargo test --locked
cargo build --release --locked
```
