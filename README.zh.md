# agy-autopatch (`agpatch`) — Google Antigravity 地区限制解锁

[English](README.md) · [Русский](README.ru.md) · **中文**

<p align="center">
  <img src="assets/hero-banner.svg" alt="agy-autopatch banner" width="100%">
</p>

[![Tests](https://github.com/rozinanime-sketch/agy-autopatch/actions/workflows/tests.yml/badge.svg)](https://github.com/rozinanime-sketch/agy-autopatch/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

用于 **[Google Antigravity](https://antigravity.google/)** 的轻量级自动补丁工具，可移除**客户端本地**的地区与资格校验（`"not available in your location"`、`"Unable to verify account eligibility"`、`"account is ineligible"`），并在**软件更新后自动重打补丁**。

支持 **CLI (`agy`)**、**Antigravity IDE (`main.js`)** 以及独立的 **`language_server`** 二进制文件（VS Code / Cursor / Windsurf / Antigravity 扩展），覆盖 **Linux、macOS 和 Windows（x86-64 与 ARM64）**。

* **零外部依赖：** 单个脚本，仅使用 Python 3.6+ 标准库（`agpatch.py`），Windows 用户也可直接下载 [**`agpatch.exe`**](https://github.com/rozinanime-sketch/agy-autopatch/releases)。
* **更新后自动恢复：** 通过 Go `pclntab` + `firstmoduledata` 按函数名定位（不依赖易失效的固定偏移），并结合 `systemd --user` (`.path`)、`launchd` (`WatchPaths`) 或 Windows 计划任务实现事件驱动的自动重打补丁（空闲时 **0 MB RAM / 0% CPU**）。
* **一键处理全部实例：** `--all` 会自动查找并修补系统中的所有 `agy`（如 `~/.local/bin/agy` 与 `~/.gemini/bin/agy`）、Antigravity IDE 和 `language_server`。
* **轻量安全：** 基于 `mmap.ACCESS_READ` 读取（私有内存 `RssAnon ≈ 9 MB`）、4 MB 分块流式写入与哈希校验、`FileLock` 文件锁、两阶段 `pending` sidecar 记录（不复制数百 MB 的 `.bak` 备份），并支持按字节完整回滚（`--restore`）。

---

## 快速安装

**Linux / macOS / Git Bash（一行命令）：**

```sh
curl -fsSL https://raw.githubusercontent.com/rozinanime-sketch/agy-autopatch/master/install.sh | sh
```

**Windows（PowerShell，无需安装 Python）：**

```powershell
irm https://raw.githubusercontent.com/rozinanime-sketch/agy-autopatch/master/install.ps1 | iex
```

或从 [**GitHub Releases**](https://github.com/rozinanime-sketch/agy-autopatch/releases) 下载 `agpatch.exe`（双击即可执行 `--all`）、`agpatch.py` 或 VS Code 状态栏扩展 `agpatch-vscode.vsix`。

- 仅安装补丁工具、不配置后台自启：`./install.sh --no-autostart`
- 完全卸载（含后台任务）：`./install.sh --uninstall`

---

## 补丁边界：能解决什么，不能解决什么

| 限制类型 | 检查位置 | 能否通过本补丁解决 |
|---|---|---|
| `"not available in your location"` / `"Unable to verify account eligibility"` / `"account is ineligible"` | 客户端本地 | **可以** |
| `400 User location is not supported for the API use.` | Google 服务端（按出口 IP） | **不可以**（需自行使用代理/VPN） |

> **实验性辅助模块：** 参见 [**`agroute/`**](agroute/README.md) — 可选的 Rust 路由检测与启动模块（Tkinter 图形界面，支持 EN/RU/ZH 与 Google 官方 222 国允许列表），可配合你自己的代理/VPN 或个人 Cloudflare Worker 使用（实际效果取决于运营商与地区）。

---

## 常用命令

```sh
agpatch                 # 修补所有检测到的 agy CLI 二进制文件
agpatch --all           # 同时处理 CLI、Antigravity IDE 和 language_server
agpatch --ide           # 仅处理 Antigravity IDE (main.js)
agpatch --ls            # 仅处理独立的 language_server
agpatch --check         # 仅检查当前补丁状态，不修改文件
agpatch --restore       # 回滚补丁，按字节恢复原始文件
agpatch /path/to/agy    # 指定具体文件路径
agpatch --quiet         # 已修补时静默跳过（通过 size+mtime_ns 快速跳过）
agpatch --status        # 每个目标一行摘要：补丁状态与自启状态
agpatch --doctor        # 诊断：版本、Python、自启状态、权限与所有目标
agpatch --json          # 为 --status / --check / --doctor 输出 JSON
agpatch --version       # 显示 agpatch 版本
agpatch --no-notify     # 失败时不发送桌面通知
```

`--doctor` 输出示例：

```
$ agpatch --doctor
agpatch 1.2.0 · Python 3.14.10 · linux
автопатч: включён (systemd), путей слежения: 4
  [cli] patched   (rw, auto) /home/user/.local/bin/agy
  [ide] patched   (rw, auto) /home/user/.local/share/antigravity-ide/resources/app/out/main.js
```

---

## 工作原理

- **CLI (`agy`) 与 `language_server`（Go 二进制）：** 解析 ELF / PE / Mach-O 的 `.text` 范围与 Go `pclntab`（通过 `firstmoduledata` 修正 `runtime.text` 基址），按函数名定位旧版与 `1.6.x` `unified` 登录流程中的校验点，从指令字节中动态读取寄存器编号并替换为等长指令，同时将原始字节与 `sha256` 保存至 `.agpatch.json` sidecar。
- **Antigravity IDE（Electron / VS Code）：** 在 `resources/app/out/main.js` 中将 `resetIsTierGCPTos(),this._*.isGoogleInternal` 替换为 `resetIsTierGCPTos(),true`，保存原始表达式至 `.agpatch.ide.json`，并清理 V8 字节码缓存（`CachedData`、`Code Cache/js`）。
- **自动保持：**
  - **Linux：** `systemd --user`（`agpatch.service` + `agpatch.path`，同时监听二进制文件与扩展根目录）；
  - **macOS：** `launchd`（`RunAtLoad` + `WatchPaths`，修改后执行 ad-hoc `codesign`）；
  - **Windows：** 计划任务（登录时 + 每小时兜底），遇到文件占用时会尝试关闭对应进程后原子替换。

---

## 许可证

MIT — 见 [LICENSE](LICENSE)。

如果这个工具帮到了你，欢迎点个 ⭐，方便更多人找到它。
