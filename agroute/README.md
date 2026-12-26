# agroute (experimental module for `agy`)

**English** · [Русский](README.ru.md) · [中文](README.zh.md)

Lightweight Rust companion module next to `agpatch.py` that:
1. checks the exit country against the official **222-code ISO 3166-1 alpha-2** allowlist shared by `antigravity.google/docs/faq` and `ai.google.dev/gemini-api/docs/available-regions`;
2. immediately skips unsupported regions (`RU`, `BY`, `CN`, `HK`, `MO`, `IR`, `KP`, `SY`, `CU`, `AF`, `MM`, and any unlisted country);
3. opens a local HTTP `CONNECT` → WebSocket tunnel to **your own personal** Cloudflare Worker (inside a `Durable Object` with `locationHint: "enam"` / `"weur"`);
4. on Linux/Android, includes a rootless `fake` ClientHello decoy for ISPs that freeze Cloudflare connections;
5. includes a simple Tkinter GUI launcher (`agroute-gui.py`, **EN / RU / ZH**).

> **Read before using**
> - **Experimental module, no permanent guarantee.** Results strongly **depend on your ISP**, region, and network rules.
> - **Cloudflare Terms of Service:** Cloudflare prohibits using Workers as general-purpose proxies/VPNs/geo-bypass tools. Deploy only **your own** personal Worker, never share your `*.workers.dev` URL or token, and use at your own risk.
> - **`locationHint` (`enam` / `weur`) is *best-effort***, not a strict Cloudflare guarantee.
> - **Avoid random public free proxies:** third-party proxies can log metadata and your IP.

---

## How it works

```text
agy / Antigravity IDE → 127.0.0.1:<port> (agroute)
                        → [Linux: fake ClientHello on :8443]
                        → wss://<your-worker>.workers.dev:8443/apiws
                        → Cloudflare Durable Object (locationHint: enam / weur)
                        → Google API (strict host allowlist, port 443 only)
```

1. `agroute` checks `/trace` on your Worker using an **external GeoIP lookup** (`ipinfo.io` / `api.country.is`) rather than `client_loc`.
2. If the country is not in the official allowlist, it immediately drops that candidate and tries the next Anycast IP from `routes.txt`.
3. Once a valid route is found, it starts a local proxy on `127.0.0.1:<port>` and passes `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` to the launched program.
4. **Worker security:**
   - `/apiws` requires `RELAY_TOKEN` (returns `403` if unset, `404` if wrong);
   - only a narrow allowlist of hosts (`google.com`, `googleapis.com`, `gstatic.com`, `googleusercontent.com`, `ipinfo.io`, `api.country.is`, `www.cloudflare.com`) on **port `443`** is permitted — it is not an open proxy.

---

## Quick Start

### Option 1 — GUI Window (Tkinter)

```sh
python3 agroute/agroute-gui.py
```

1. Click **SETUP WORKER** (runs `setup.sh` in a terminal and opens Cloudflare login in your browser).
2. Click **CHECK ROUTE**.
3. Click **DEPLOY AGY** (or **LAUNCH IDE** for Antigravity IDE).

Switch **EN / RU / ZH** in the top-right corner.

### Option 2 — Terminal

```sh
cd agroute
./setup.sh      # installs pre-built binary (or builds with cargo), creates token.txt, deploys Worker
agroute-run     # launches agy through the tunnel
```

Other examples:
```sh
agroute-run -- antigravity-ide
agroute-run -- curl -sS https://ipinfo.io/json
agroute --check
agroute --json
agroute --lang zh --help
```

### Requirements for `./setup.sh`
- `npx` (Node.js)
- `curl`, `openssl`
- `cargo` (Rust 1.88+) — **only needed when building from source** (release archives already include the binary)
- A free Cloudflare account (no card required).

---

## Platforms & `zapret`

### Linux / Android
- Built-in `fake` decoy (`AGROUTE_FAKE=1`) works **without root** (`mmap` + `vmsplice` + `splice` + `IP_TTL` + `TCP_MD5SIG`).
- `tunnel.rs` makes up to 3 attempts: **1–2 with `fake`**, **3rd as plain TLS** (helps automatically if you already have a VPN or a clean ISP).

### Windows & External DPI Tools (`zapret`, `zapret2`, `GoodbyeDPI`)
The built-in `fake.rs` is Linux/Android-only. On Windows (or Linux ISPs where `fake` doesn't match):
1. Run **`zapret`**, **`zapret2`**, or **`GoodbyeDPI`** alongside `agroute`.
2. Launch `agroute` with `AGROUTE_FAKE=0`:
   ```sh
   AGROUTE_FAKE=0 agroute --routes ... --run -- agy
   ```

> Pre-built `agroute-linux-x86_64.tar.gz` and `agroute-windows-x86_64.zip` archives are attached to GitHub Releases. Built-in Windows `WinDivert` support is not included yet.

---

## Configuration (`~/.config/agroute/`)

| File | Purpose |
|---|---|
| `routes.txt` | Candidate routes (one per line, `#` comments): `direct`, `http://...`, `socks5h://...`, `wss://<worker>.workers.dev:8443/apiws@<edge_ip>` |
| `token.txt` | `RELAY_TOKEN` secret (`chmod 600`, created by `setup.sh`). Takes precedence over `AGROUTE_RELAY_TOKEN`. |
| `pin.txt` | Optional: manually pin one route (useful if you have many proxies) |

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `AGROUTE_RELAY_TOKEN` | from `token.txt` | Worker secret |
| `AGROUTE_FAKE` | `1` (in `agroute-run`) | Enable/disable Linux `fake` decoy (`1` / `0`) |
| `AGROUTE_FAKE_SNI` | `www.google.com` | Decoy SNI hostname |
| `AGROUTE_FAKE_TTL` | `12` | Decoy TTL (try `6`–`16` depending on your ISP) |
| `AGROUTE_DENY` | `RU,BY,CN,HK,MO,IR,KP,SY,CU,AF,MM` | Extra denied country codes |
| `AGROUTE_LANG` | auto (`LC_ALL`/`LANG`) | Output language: `en`, `ru`, `zh` |
| `AGROUTE_VERBOSE` | `0` | `1` — verbose connection logs on `stderr` |

---

## Cloudflare Free Limits (Durable Objects)

Reset daily at **00:00 UTC**:
- **Requests:** **100,000 / day** (includes HTTP requests **and WebSocket messages**).
- **Duration:** **13,000 GB-s / day** (~28 hours active wall-clock time on a 128 MB isolate).
- **SQLite storage:** 5 GB (**0 bytes used** — required only to enable Durable Objects on the Free plan).

---

## Build & Tests

```sh
cd agroute
cargo test --locked
cargo build --release --locked
```
