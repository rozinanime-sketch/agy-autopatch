# agy-autopatch (`agpatch`) — Google Antigravity Region Bypass

**English** · [Русский](README.ru.md) · [中文](README.zh.md)

<p align="center">
  <img src="assets/hero-banner.svg" alt="agy-autopatch banner" width="100%">
</p>

[![Tests](https://github.com/rozinanime-sketch/agy-autopatch/actions/workflows/tests.yml/badge.svg)](https://github.com/rozinanime-sketch/agy-autopatch/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Patcher for **[Google Antigravity](https://antigravity.google/)** that removes **client-side** region and eligibility checks (`"not available in your location"`, `"Unable to verify account eligibility"`) and **survives program updates**.

Supports **CLI (`agy`)**, **Antigravity IDE (`main.js`)**, and standalone **`language_server`** binaries (VS Code / Cursor / Windsurf / Antigravity extensions) on **Linux, macOS, and Windows (x86-64 and ARM64)**.

* **Zero dependencies:** single Python 3.6+ stdlib script (`agpatch.py`), or standalone **`agpatch.exe`** on Windows (see [Releases](https://github.com/rozinanime-sketch/agy-autopatch/releases)).
* **Survives updates:** locates Go functions via `pclntab` symbol tables instead of fragile hard-coded byte offsets, and re-patches automatically via `systemd --user` (`path` unit), `launchd` (`WatchPaths`), or Windows Task Scheduler.
* **Patches all instances:** detects and patches every installed `agy` (e.g. both `~/.local/bin/agy` and `~/.gemini/bin/agy`), IDE, and `language_server` in one run (`--all`).

## Quick Install

**Linux / macOS / Git Bash (one-liner):**

```sh
curl -fsSL https://raw.githubusercontent.com/rozinanime-sketch/agy-autopatch/master/install.sh | sh
```

**Windows (PowerShell, no Python required):**

```powershell
irm https://raw.githubusercontent.com/rozinanime-sketch/agy-autopatch/master/install.ps1 | iex
```

Or download `agpatch.exe` directly from [**GitHub Releases**](https://github.com/rozinanime-sketch/agy-autopatch/releases) and double-click it (or run `agpatch.exe --all`).

```
$ agpatch --check
file:    /home/user/.local/bin/agy
format:  elf, x64, 285426664 bytes
sha256:  13fb63aa43f4e046…
  x64_s1    hasValidAuth (PersonalAuthValidator.Validate) patched @0x9D25994
  x64_s2    eligibility (handleAuthResult.func1)          patched @0xA505012
already patched: x64_s1 @0x9D25994, x64_s2 @0xA505012
```

---

## How the client-side bypass works

Antigravity ships across three different targets, and `agpatch` handles each one at the exact layer where the check lives:

```
┌─────────────────────────────────────────────────────────────────────────┐
│ 1. Antigravity CLI (agy) & standalone language_server (Go binaries)     │
│    Parse ELF/PE/Mach-O -> read Go pclntab symbol table -> locate:       │
│      • authclient.(*PersonalAuthValidator).Validate  (x64_s1 / arm64_a1)│
│      • authclient.checkEnterpriseOnboarding                             │
│      • backend.(*ServerBackend).handleAuthResult.func1 (x64_s2/arm64_a2)│
│      • unified plan selection (agy 1.6+, optional, x64_u1..u6)          │
│        usesLoginPlanSelection / checkFreeTierEligibility                │
│        ValidateConsumerPlan / HasEligibilityBlock                       │
│        ShouldStartUnifiedPlanSelection                                  │
│    Decode register from instruction bytes -> force valid auth / skip    │
│    eligibility drop. Same-length machine-code patch + .agpatch.json     │
├─────────────────────────────────────────────────────────────────────────┤
│ 2. Antigravity IDE (Electron / VS Code fork)                            │
│    resources/app/out/main.js:                                           │
│      resetIsTierGCPTos(),this._*.isGoogleInternal  ->  ... ,true        │
│    Clears V8 bytecode caches (CachedData, Code Cache/js) + ad-hoc       │
│    re-signs the macOS .app bundle so the modified JS actually runs.     │
├─────────────────────────────────────────────────────────────────────────┤
│ 3. Surviving updates                                                    │
│    Linux systemd --user (.path) / macOS launchd (WatchPaths) / Windows  │
│    schtasks watch all detected agy, IDE, and language_server paths.     │
└─────────────────────────────────────────────────────────────────────────┘
```

Because Go sites are located by **function name** in `pclntab` and register numbers are decoded from the instruction itself, stack-offset shifts between releases (like `[rsp+0x70]` → `[rsp+0x78]` between `1.5.18` and `1.5.22`) do not break the patcher.

---

## Scope: what this patch does NOT do

**It does not replace a VPN/proxy for server-side IP checks.**

| Check | Where | Removed by the patch |
|---|---|---|
| `"not available in your location"` / `"Unable to verify account eligibility"` | in the client | **yes** |
| `400 User location is not supported for the API use.` | on Google's server | **no** |

> **Experimental companion module:** see [**`agroute/`**](agroute/README.md) — an optional Rust route-checker and launcher (Tkinter GUI, EN/RU/ZH, official 222-country allowlist) that can be used with your own proxy/VPN or an experimental personal Cloudflare Worker relay. Depends on your ISP and region.

The string `User location is not supported` is not in the binary at all — Google's server produces it based on your IP. Verified on a Russian IP without a proxy:

```
claude-sonnet-4-6     -> WORKS
gpt-oss-120b-medium   -> WORKS
gemini-3.8-flash-low  -> FAILED_PRECONDITION (code 400)
```

So after patching, **non-Gemini models work without a VPN; Gemini requires a proxy or VPN**.

<details>
<summary>Note on server-side model availability</summary>

The set of available models comes from the server (`fetchAvailableModels`) and does not depend on the patch. In late November 2026 an account received Gemini, Claude and gpt-oss; since 2 December the same account saw only Gemini models in `agy models` — Claude and gpt-oss were removed on Google's side (verified on both 1.5.18 and 1.5.22). If a model is absent from the catalogue, `--model` returns `model X is not recognized`, and no local patch can change that.

</details>

---

## Requirements

**Python 3.6 or newer** — nothing else. No pip, no virtualenv, no dependencies:
standard library only (`argparse, hashlib, io, itertools, json, os, re, shutil,
struct, subprocess, sys`).

Verified by running on real 3.6, 3.7, 3.8, 3.11, 3.13 and 3.14 — including the
patch itself, not just `--check`. Three tests guard the boundary:
`bytes.hex(sep)` arrived in 3.8 and `subprocess.run(capture_output=)` in 3.7, and
both have already broken the patcher on older versions once.

## Installation

```sh
git clone <this-repo> && cd agpatch
./install.sh
```

Or in one line, without cloning:

```sh
curl -fsSL https://raw.githubusercontent.com/rozinanime-sketch/agy-autopatch/master/install.sh | sh
```

The script installs the patcher to `~/.local/bin/agpatch`, checks that it finds
the patch sites in your build, and sets up automatic re-patching:

- **Linux** — two `systemd --user` units: `agpatch.service` (runs once at login)
  and `agpatch.path` (fires the moment agy is updated). There is no periodic
  timer: it polled the file every ten minutes even though a file change is
  visible immediately;
- **macOS** — a launchd agent: `RunAtLoad` (at login) and `WatchPaths` (on
  update). `StartInterval` is not needed either;
- **Windows** — two Task Scheduler entries: `agpatch` at login and
  `agpatch-hourly` once an hour as a fallback (there is no systemd path-unit
  equivalent there).

Patcher only, without autostart: `./install.sh --no-autostart`.

Remove everything: `./install.sh --uninstall` (an old `agpatch.timer` is cleaned
up too).

## Manual use

```sh
agpatch                 # patch all detected agy CLI binaries
agpatch --all           # CLI, Antigravity IDE, and language_server
agpatch --ide           # Antigravity IDE (main.js) only
agpatch --ls            # standalone language_server binaries only
agpatch --check         # report the state only
agpatch --restore       # remove the patch
agpatch /path/to/agy    # point at a specific binary
agpatch --quiet         # stay silent when already patched (fast-skip via size+mtime_ns)
agpatch --status        # one line per binary: patched or not, autostart on or off
agpatch --doctor        # diagnostics: version, Python, autostart, permissions, targets
agpatch --json          # machine-readable JSON output for --status, --check, or --doctor
agpatch --version       # print agpatch version
agpatch --no-notify     # no desktop notification on failure
```

Binaries are opened via `mmap.ACCESS_READ` with `madvise` hints and patched
atomically using streaming 4 MB chunks (no full-file copy in Python heap).
On Linux, `install.sh` also watches existing extension root directories so
`language_server` updates into new version folders trigger `agpatch.service`.

Exit codes: `0` — patched, or already was; `1` — sites not found (the version
changed) or a rollback is impossible. On `1` the file is **not modified**, and a
desktop notification is shown (Linux `notify-send`, macOS `osascript`). That
matters for autostart: without it you would only learn about a breakage after an
agy update from strange agent answers.

`--status` and `--doctor` look like this:

```
$ agpatch --status
patched: /home/user/.local/bin/agy (x64, 272 MB) · autostart enabled (systemd)

$ agpatch --doctor
agpatch 1.2.0 · Python 3.14.10 · linux
автопатч: включён (systemd), путей слежения: 4
  [cli] patched   (rw, auto) /home/user/.local/bin/agy
  [ide] patched   (rw, auto) /home/user/.local/share/antigravity-ide/resources/app/out/main.js
```

## Two products, two different checks

Antigravity comes as two separate programs, and they are patched differently:

| | CLI (`agy`) | Antigravity IDE |
|---|---|---|
| what it is | a single Go binary | an Electron app (VS Code fork) |
| where the check lives | Go functions **inside** the binary | JavaScript in `resources/app/out/main.js` |
| what the patch does | edits machine code | replaces a JS expression with `true` |
| language server | compiled in | downloaded on first launch |

The IDE's check sits after `resetIsTierGCPTos(),`:

```js
resetIsTierGCPTos(),this._productService.isGoogleInternal){ ... }
```

`isGoogleInternal` is "is this a Google employee". The internal branch skips the
region check; the external one goes to the project picker and dies on
eligibility. The patch makes the condition `true`:

```js
resetIsTierGCPTos(),true){ ... }
```

The field name is minified and changes between builds, so the pattern matches any
`this._<anything>.isGoogleInternal`, not a fixed string.

This check is **not** in the IDE's main binary: `antigravity-ide` (190 MB) contains
`PersonalAuthValidator` zero times, and no `language_server` file ships in the
archive at all. Patching the binary would change nothing.

`--all` patches both; if the IDE is not installed, that is not an error — most
people only have the CLI. The IDE patch keeps a sidecar with the original
expression, because the minified field name cannot be recovered by computation
once it has been replaced.

After patching the IDE, restart it: it caches compiled JavaScript, and the
patcher drops `CachedData` and `Code Cache/js` so the old code is not replayed.

On macOS the edited `main.js` breaks the app bundle signature, so the patcher
re-signs the bundle (`codesign --force --deep --sign -`).

None of this makes Gemini work without a VPN — that refusal is server-side, for
both products.

## Where the binary lives

The patcher finds it itself: `agy` in `PATH`, then `~/.local/bin`, `~/bin`,
`/usr/local/bin`, `/opt/homebrew/bin`, `/usr/bin`, `~/.gemini/bin`.
On Windows — `%LOCALAPPDATA%\Programs\antigravity-cli` and neighbouring paths.

For the IDE it looks for `resources/app/out/main.js` under `/opt`, `/usr/share`,
`~/.local/share`, `~/Applications`, `/Applications` (macOS) and the corresponding
Windows roots — known locations only, never a full disk walk.

Important: since 1.x the language server is **compiled into `agy` itself** —
there is no separate `language_server` file on Linux, so a single file is patched.

---

## Which checks are removed

### 1. `hasValidAuth` — `PersonalAuthValidator.Validate`

This is what the original `agpatch.exe` patches on Windows.

x86-64:

```
48 85 db           test rbx,rbx
75 xx              jne  <refusal>
80 78 08 00        cmp  byte [rax+8],0     <- patch
74 xx              je   <refusal>
48 8b 54 24 70     mov  rdx,[rsp+0x70]
```

becomes

```
c6 40 08 01        mov  byte [rax+8],1
90 90              nop ; nop
```

In `1.6.6` the compiler inserts a two-byte nop between the check and the branch:
`80 78 08 00 66 90 74 xx`. The meaning is unchanged, only the site grows to
eight bytes (`c6 40 08 01 90 90 90 90`); the patcher recognises both forms by
symbol name. The long file-wide fallback signature still matches the
pre-1.6.6 shape only.

ARM64 — same semantics, different instructions:

```
03 20 40 39        ldrb w3,[x0,#8]
a3 01 00 36        tbz  w3,#0,<refusal>    <- patch
e3 13 48 a9        ldp  x3,x4,[sp,#0x80]
```

becomes

```
23 00 80 52        mov  w3,#1
03 20 00 39        strb w3,[x0,#8]
```

### 2. `handleAuthResult.func1` — new in 1.5.18

A second gate. It decides on the same flag but **before** the first check is
reached, so patching site 1 alone is not enough: the session died with
`Eligibility check failed: ... not currently available in your location`.

x86-64:

```
48 85 c0                    test rax,rax
0f 85 xx xx xx xx           jne  <...>
48 85 c9                    test rcx,rcx
0f 84 xx xx xx xx           je   <good path>
80 79 08 00                 cmp  byte [rcx+8],0     <- patch
0f 85 xx xx xx xx           jne  <Account ineligible>
48 89 c8                    mov  rax,rcx
```

becomes

```
c6 41 08 01                 mov  byte [rcx+8],1
e9 xx xx xx xx              jmp  <good path>      (rel32 derived from the original jne)
90                          nop
```

ARM64 — `ldrb w2,[x0,#8] ; tbnz w2,#0,<good>` → `mov w2,#1 ; tbnz ...`.

The `jmp`/`je` displacements are **not hard-coded**: they are derived from the
surviving branch, so the patch survives a rebuild with different addresses.

---

## What changed in antigravity-cli 1.6.x: unified login

Since 1.5.31 Google added a *unified* Google sign-in path (`unified_oauth.go`),
and it is the default (`AGY_UNIFIED_LOGIN=1`; the variable also accepts
`on`/`true` and `0`/`gcp`/`consumer` for the old path). The unified path
activates on a **fresh login**, not on a token refresh, so an old session may
keep working while the next `agy login` lands in the new flow:

* `auth.RunCLILogin` → `unifiedGoogleSignIn` → `(*AuthClient).LoginUnified`
* `authclient.DiscoverUnifiedPlans` / `discoverUnifiedPlanDecision` asks the
  server for plans. The server may answer with a `refusal` field — for example
  `Your current account is not eligible for Antigravity, because it is not
  currently available in your location.` The string is not in the binary: it
  is a server-side region/account check and cannot be patched away.
* `unifiedLoginFlow.usesLoginPlanSelection` (returns `true`) asks the user to
  pick a plan; `ValidateConsumerPlan` and `checkFreeTierEligibility` validate it.
* The `AGY_UNIFIED_LOGIN` gate is inlined at ~48 call sites in 39 functions, so
  patching the `unifiedLoginEnabled` function alone changes nothing.

The old client-side gates (`PersonalAuthValidator.Validate`,
`handleAuthResult.func1`) are still in 1.6.4 and are still patched by this
patcher.

### The plan-selection gates (x64_u1..u6, agy 1.6+)

The *client* half of the unified path is now patched as well. These six sites
exist only in 1.6.x, so they are marked `optional`: on 1.5.22 their absence is
not an error, and an older binary is patched exactly as before.

| id | function | what the patch does |
|----|----------|---------------------|
| `x64_u1` | `authclient.unifiedLoginFlow.usesLoginPlanSelection` | `mov eax,1` → `xor eax,eax` (false) |
| `x64_u2` | `authclient.(*unifiedLoginFlow).usesLoginPlanSelection` | same, keeping the nil check |
| `x64_u3` | `authclient.checkFreeTierEligibility` | `xor eax,eax; ret` (false) |
| `x64_u4` | `authclient.ValidateConsumerPlan` | `je ok` → `jmp ok`, the consumer probe always passes |
| `x64_u5` | `store.(*Store).HasEligibilityBlock` | `xor eax,eax; ret` (no block) |
| `x64_u6` | `store.(*Store).ShouldStartUnifiedPlanSelection` | `xor eax,eax; ret` (no plan picker) |

`backend.(*ServerBackend).NeedsPlanSelection` reads the flow through
`authclient.(*AuthClient).UsesPlanSelection`, which calls the flow method from
`x64_u1`/`x64_u2`, so patching those two switches the whole check off.

What a binary patch cannot reach is the **server** answer. With all eight sites
patched, `agy -p` still returns
`FAILED_PRECONDITION (code 400): User location is not supported for the API
use.`, and the **stock** 1.6.4 returns exactly the same error; the log shows
`aicode_scope.go: LOCATION_NOT_ELIGIBLE` followed by the CCPA fallback. The
plan-selection refusal is gone, the location refusal remains: it is decided by
the request origin, not by the client.

### Why 1.6.4 needed a `runtime.text` base fix

Go `pclntab` `entryoff` values are relative to `runtime.text`, not to the start
of the `.text` section. In 1.6.4 `firstmoduledata.text` = `Va(.text) + 0x80`:
the first 0x80 bytes of `.text` are not Go code, so `body()` computed from the
start of `.text` missed every symbol by 0x80. The patcher now reads the base
from `firstmoduledata`:

* PIE ELF — `R_*_RELATIVE` relocations in `.rela.dyn` (`+0x00` pcHeader,
  `+0x08` funcname, `+0x68` pcln, `+0xb0` text);
* non-PIE ELF / PE / Mach-O — the same fields stored directly in data sections;
* nothing found — fall back to the start of `.text`, as before.

Verified on 1.6.4 (`base = 0xa222080`) and 1.5.22 (`base = 0x7839080`); the
symbol search for both old sites still works on both binaries, and the test
suite is now 110 tests.

---

## Rollback

The patch keeps a file named `agy.agpatch.json` next to the binary with the
original site bytes — this makes rollback exact on every platform, including
ARM64, where the original `tbz` displacement cannot be recovered by computation.

If the sidecar is lost, rollback on x86-64 still works (the bytes are derived
from the surviving instructions), while on ARM64 the patcher says plainly that a
sidecar is required.

## A new agy release

The patcher is not tied to a version. Hard-coded byte signatures break at the
slightest code change: between 1.5.18 and 1.5.22 Google moved the stack by eight
bytes (`mov rdx,[rsp+0x70]` → `[rsp+0x78]`), and the old anchor stopped matching.
So the search works differently:

```
1. parse the Go symbol table (pclntab) — it exists in every build
2. find the required package function by NAME
3. search a short pattern only inside that function's body
```

The names `authclient.(*PersonalAuthValidator).Validate` and
`backend.(*ServerBackend).handleAuthResult.func1` are part of the Go code; they
survive a version change the same way the authentication logic itself does.
Inside the function the pattern is short (`cmp byte [reg+8],0` plus a conditional
branch), and **the register and offset are read from the bytes found**: the patch
writes to the very field the original checked. So even a change from `rax` to
`rbx`, or from `[x0,#8]` to another field, will not defeat it.

Verified: 1.5.18 and 1.5.22, all eight platforms, patch → rollback cycle
byte-for-byte.

If pclntab cannot be parsed (unknown packing), the patcher says so plainly and
falls back to long byte signatures over the whole file — less robust, but better
than nothing.

### What exactly is checked about pclntab

The magic number alone is not enough: a forged table with plausible fields
contains it too. The patcher requires the following.

| check | what it protects against |
|---|---|
| `ptrSize == 8`, `minLC` is 1 or 4 | a table from another architecture |
| `nfunc` within sane limits, the `functab` block inside the file | offsets past the end of the file |
| `pcHeader` fields in order (`funcname` before `pcln`) | shuffled fields that still look plausible |
| `entryoff` monotonically increasing and inside `.text` | the wrong table, or an inflated `nfunc` |
| 17 `functab` entries resolve to non-empty names | corrupted `funcoff` |

The last check matters more than the rest: in a genuine table every entry yields
a non-empty name, while in a corrupted one `funcoff` leads to an arbitrary place
in the file. A sample is checked, not a single entry — one entry may land on valid
bytes by accident. A full pass over 200 thousand entries would cost another
~150 ms, hence 17 points.

All of it together costs about 30 ms out of 800 — under 4% of startup time — and
every check has already caught a real bug.

### Tests

```sh
python3 -m unittest discover -s tests -v
```

Python 3.6+ and standard library only. The suite runs in CI on Linux, macOS and
Windows (Python 3.11 and 3.13) plus containerised 3.6, 3.7 and 3.8 — see
`.github/workflows/tests.yml`.

No real agy is needed: `tests/synth.py` builds small ELF, PE and Mach-O files in
memory with the patch sites inside (bytes taken from the real 1.5.22 binary and
cross-checked against the disassembler). The suite covers parsing of every
format, architecture detection, symbol-based and pattern-based search, the
byte-for-byte patch → rollback cycle, sidecar corruption, partial rollback and
concurrent runs.

The rule: a review finding is either reproduced by a test or treated as theory.
That is the only thing keeping the project out of endless "just in case" edits.

### Concurrent runs

A patch is "read the file, modify, write". If two processes do that at once, the
second writes a result computed from a stale copy and the sidecar diverges from
the file. The patcher therefore takes an exclusive lock
(`fcntl.flock` on `<binary>.agpatch.lock`, `msvcrt.locking` on Windows) **before**
reading and holds it until the write finishes; `--check` and `--status` only read
and take no lock.

There is a window between swapping the binary and writing the sidecar. It is
closed as follows: first a sidecar with `"pending": true` is written, then the
file is replaced, then `pending` is removed. If the process is killed halfway,
the next run accepts such a sidecar only after verifying that **every** patch
recorded in it is actually present in the file; otherwise the original bytes stay
untouched and rollback proceeds by computation.

### Bounds and container classes

`name()` and `body()` do not trust the table: the index must fall within range,
`funcoff` inside the name block, `start` inside the file, the name no longer than
4096 bytes. For the last function the body end comes from the size of the
`.text` section rather than a fixed limit.

`_elf_text()` respects the class: in ELF32 `e_shoff` is a four-byte field at
0x20, in ELF64 an eight-byte field at 0x28. Big-endian ELF is rejected
explicitly rather than read as little-endian: otherwise the offsets would look
plausible and the patch would land in the wrong place.

For the case where Google changes the **structure itself** (renames functions or
rewrites the logic), there is a safety net: the patcher does not touch the file
unless the sites are found unambiguously:

```
sites not found unambiguously: ['x64_s2']. The version changed — a new signature
is required (see README). File not modified.
```

and exits with code `1`. Autostart in that case **breaks nothing** — the binary
stays working, merely unpatched. That is exactly what happened on the move to
1.5.22: the system did not damage agy, it waited for the signature update.

Useful when analysing: `llvm-objdump -d --arch-name=aarch64` for ARM64,
`objdump -D -b binary -m i386:x86-64 -M intel` for x86-64.

---

## Verified builds

Signatures cross-checked on the official **1.5.18** and **1.5.22** builds
(`antigravity-cli-auto-updater` manifests), one site of each kind per build:

| build | site 1 | site 2 |
|---|---|---|
| `linux_amd64` | ✓ | ✓ |
| `linux_amd64_musl` | ✓ | ✓ |
| `linux_arm64` | ✓ | ✓ |
| `linux_arm64_musl` | ✓ | ✓ |
| `darwin_amd64` | ✓ | ✓ |
| `darwin_arm64` | ✓ | ✓ |
| `windows_amd64` | ✓ | ✓ |
| `windows_arm64` | ✓ | ✓ |

The patch → rollback cycle was verified with a byte-for-byte sha256 match on all
eight builds of both versions.

`1.6.4` (`linux_amd64`, the build installed on this machine) was checked
separately: the `runtime.text` base resolved to `0xa222080` (`foff + 0x80`),
both old sites (`x64_s1`, `x64_s2`) were found by symbol name, and the patcher
reported them as already patched. Other architectures of 1.6.4 have not been
checked.

`1.6.6` (`linux_amd64`, 378 069 992 bytes) was checked after an issue report
(#1): all eight sites are found by symbol name. Site `x64_s1` moved from six to
eight bytes because `66 90` appeared between `cmp` and `je`; patch and rollback
on a copy matched the original sha256. Other architectures of 1.6.6 have not
been checked.

The macOS branch is a known gap: the `codesign --force --sign -` re-signing and
the launchd units are written but have not been exercised on real Apple hardware
— only the Mach-O parsing is covered by tests. Reports from a real Mac are
welcome.

## License

MIT. See [LICENSE](LICENSE).
