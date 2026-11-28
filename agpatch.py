#!/usr/bin/env python3
"""agpatch — снимает клиентские проверки региона/eligibility в Antigravity CLI (agy).

Работает с бинарником любой платформы: Linux (glibc и musl), macOS, Windows,
на x86-64 и ARM64. Патчер не запускает agy и не требует wine — он правит байты
по сигнатурам, а не по жёстко зашитым смещениям, поэтому переживает обновления.

Снимаются две проверки:

  1. hasValidAuth / PersonalAuthValidator — флаг «регион валиден» ставится в true;
  2. handleAuthResult (появилась в 1.5.18) — сессия больше не отбрасывается
     с сообщением «Account ineligible: ... not currently available in your location».

ЧЕГО ПАТЧ НЕ ДЕЛАЕТ: не обходит серверную геолокацию. Gemini-модели всё равно
отвечают 400 «User location is not supported for the API use.» — это решение
принимается на стороне Google по IP. Claude и gpt-oss после патча работают.

Сигнатуры сверены на сборках 1.5.18: linux_amd64, linux_amd64_musl,
linux_arm64, linux_arm64_musl, darwin_amd64, darwin_arm64, windows_amd64,
windows_arm64 — по одной площадке каждого вида в каждой сборке.
"""
import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys

# ── площадки x86-64 ─────────────────────────────────────────────────────
# 1) PersonalAuthValidator.Validate:
#    test rbx,rbx ; jne fail ; cmp byte [rax+8],0 ; je fail ; mov rdx,[rsp+0x70]
X64_S1 = re.compile(
    rb"\x48\x85\xdb\x75(.)\x80\x78\x08\x00\x74(.)\x48\x8b\x54\x24\x70", re.S)
X64_S1_AT, X64_S1_LEN = 5, 6
X64_S1_NEW = bytes.fromhex("c64008019090")     # mov byte [rax+8],1 ; nop ; nop
X64_S1_OLD = b"\x80\x78\x08\x00\x74"           # + смещение je (1 байт)
X64_S1_PATCHED = re.compile(
    rb"\x48\x85\xdb\x75(.)" + X64_S1_NEW + rb"\x48\x8b\x54\x24\x70", re.S)

# 2) handleAuthResult.func1:
#    test rax,rax ; jne ; test rcx,rcx ; je good ; cmp byte [rcx+8],0 ; jne good ; mov rax,rcx
X64_S2 = re.compile(
    rb"\x48\x85\xc0\x0f\x85(....)\x48\x85\xc9\x0f\x84(....)"
    rb"\x80\x79\x08\x00\x0f\x85(....)\x48\x89\xc8", re.S)
X64_S2_AT, X64_S2_LEN = 18, 10
X64_S2_NEW_HEAD = bytes.fromhex("c6410801")    # mov byte [rcx+8],1
X64_S2_PATCHED = re.compile(
    rb"\x48\x85\xc0\x0f\x85(....)\x48\x85\xc9\x0f\x84(....)"
    rb"\xc6\x41\x08\x01\xe9(....)\x90\x48\x89\xc8", re.S)

# ── площадки ARM64 (AArch64) ────────────────────────────────────────────
# 1) hasValidAuth: ldrb w3,[x0,#8] ; tbz w3,#0,skip ; ldp x3,x4,[sp,#0x80] ;
#    stp x3,x4,[x0,#0x60]  ->  mov w3,#1 ; strb w3,[x0,#8] ; (тот же хвост)
ARM_A1 = re.compile(
    rb"\x03\x20\x40\x39[\x03\x23\x43\x63\x83\xa3\xc3\xe3].[\x00-\x07]\x36"
    rb"\xe3\x13\x48\xa9\x03\x10\x06\xa9", re.S)
ARM_A1_AT, ARM_A1_LEN = 0, 8
ARM_A1_NEW = bytes.fromhex("23008052032000 39".replace(" ", ""))
ARM_A1_PATCHED = re.compile(
    rb"\x23\x00\x80\x52\x03\x20\x00\x39"
    rb"\xe3\x13\x48\xa9\x03\x10\x06\xa9", re.S)

# 2) eligibility: ldrb w2,[x0,#8] ; tbnz w2,#0,eligible ; bl IneligibilityFromResult
#    ->  mov w2,#1 ; tbnz w2,#0,eligible   (tbnz сохраняется как есть)
ARM_A2 = re.compile(
    rb"\x02\x20\x40\x39[\x02\x22\x42\x62\x82\xa2\xc2\xe2].[\x00-\x07]\x37"
    rb"...[\x94-\x97]\xe0\x87\x0e\xa9\xe2\x8f\x0f\xa9\xe4\x97\x10\xa9\xe6\x9f\x11\xa9",
    re.S)
ARM_A2_AT, ARM_A2_LEN = 0, 4
ARM_A2_NEW = bytes.fromhex("22008052")         # mov w2,#1
ARM_A2_PATCHED = re.compile(
    rb"\x22\x00\x80\x52[\x02\x22\x42\x62\x82\xa2\xc2\xe2].[\x00-\x07]\x37"
    rb"...[\x94-\x97]\xe0\x87\x0e\xa9\xe2\x8f\x0f\xa9\xe4\x97\x10\xa9\xe6\x9f\x11\xa9",
    re.S)

SITES = {
    "x64": [
        ("x64_s1", X64_S1, X64_S1_PATCHED, X64_S1_AT, X64_S1_LEN,
         "hasValidAuth (PersonalAuthValidator.Validate)"),
        ("x64_s2", X64_S2, X64_S2_PATCHED, X64_S2_AT, X64_S2_LEN,
         "eligibility (handleAuthResult.func1)"),
    ],
    "arm64": [
        ("arm64_a1", ARM_A1, ARM_A1_PATCHED, ARM_A1_AT, ARM_A1_LEN,
         "hasValidAuth (arm64)"),
        ("arm64_a2", ARM_A2, ARM_A2_PATCHED, ARM_A2_AT, ARM_A2_LEN,
         "eligibility (arm64)"),
    ],
}

SIDECAR_SUFFIX = ".agpatch.json"


# ── определение платформы бинарника ─────────────────────────────────────
def detect_arch(data):
    """Возвращает ('x64'|'arm64', 'elf'|'macho'|'pe') или бросает ValueError."""
    if data[:4] == b"\x7fELF":
        if len(data) < 20:
            raise ValueError("обрезанный ELF")
        mach = struct.unpack_from("<H", data, 18)[0]
        arch = {0x3E: "x64", 0xB7: "arm64"}.get(mach)
        if not arch:
            raise ValueError(f"неизвестная ELF-архитектура e_machine=0x{mach:X}")
        return arch, "elf"
    if data[:2] == b"MZ":
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            raise ValueError("не найдена PE-подпись")
        mach = struct.unpack_from("<H", data, e_lfanew + 4)[0]
        arch = {0x8664: "x64", 0xAA64: "arm64"}.get(mach)
        if not arch:
            raise ValueError(f"неизвестная PE-архитектура machine=0x{mach:X}")
        return arch, "pe"
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        cputype = struct.unpack_from("<I", data, 4)[0]
        arch = {0x01000007: "x64", 0x0100000C: "arm64"}.get(cputype)
        if not arch:
            raise ValueError(f"неизвестная Mach-O архитектура cputype=0x{cputype:X}")
        return arch, "macho"
    raise ValueError("не ELF, не PE и не Mach-O — это не бинарник Antigravity CLI")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def scan(data, arch):
    """[(site_id, offset, stock?, описание)] — по одной площадке каждого вида."""
    found = []
    for sid, sig, sig_patched, at, ln, desc in SITES[arch]:
        stock = [m.start() + at for m in sig.finditer(data)]
        patched = [m.start() + at for m in sig_patched.finditer(data)]
        found.append((sid, desc, stock, patched, ln))
    return found


def x64_s2_new_bytes(data, off):
    """mov byte [rcx+8],1 ; jmp <хороший путь> ; nop — rel32 из исходной jne."""
    disp = int.from_bytes(data[off + 6:off + 10], "little", signed=True)
    rel = (disp + 1) & 0xFFFFFFFF
    return X64_S2_NEW_HEAD + b"\xe9" + rel.to_bytes(4, "little") + b"\x90"


def build_patch(data, sid, off):
    if sid == "x64_s1":
        return X64_S1_NEW
    if sid == "x64_s2":
        return x64_s2_new_bytes(data, off)
    if sid == "arm64_a1":
        return ARM_A1_NEW
    return ARM_A2_NEW


def computed_restore(data, sid, off, ln):
    """Восстановление без sidecar: работает там, где байты вычисляемы."""
    if sid == "x64_s1":
        fail = off + data[off - 1]          # цель jne перед cmp
        je = (fail - (off + 6)) & 0xFF
        return X64_S1_OLD + bytes([je])
    if sid == "x64_s2":
        rel = int.from_bytes(data[off + 5:off + 9], "little", signed=True)
        je = (rel - 1) & 0xFFFFFFFF
        return b"\x80\x79\x08\x00\x0f\x85" + je.to_bytes(4, "little")
    if sid == "arm64_a1":
        # патч перезаписывает и ldrb, и tbz (дисплейсмент tbz зависит от версии),
        # поэтому без sidecar исходные байты не восстановить
        return None
    return b"\x02\x20\x40\x39"              # ldrb w2,[x0,#8]


def sidecar_path(path):
    return path + SIDECAR_SUFFIX


def write_atomic(path, buf):
    tmp = path + ".agpatch.tmp"
    with open(tmp, "wb") as f:
        f.write(buf)
        f.flush()
        os.fsync(f.fileno())
    shutil.copystat(path, tmp)
    os.replace(tmp, path)


def resign_macos(path):
    """Патч ломает подпись; на Apple Silicon неподписанный бинарь не запустится."""
    if sys.platform != "darwin":
        return None
    try:
        r = subprocess.run(["codesign", "--force", "--sign", "-", path],
                           capture_output=True, text=True)
        return "подписан ad-hoc" if r.returncode == 0 else f"codesign: {r.stderr.strip()[:120]}"
    except FileNotFoundError:
        return "codesign не найден — подпишите вручную"


def main():
    ap = argparse.ArgumentParser(
        description="Патч клиентских проверок региона в Antigravity CLI (agy). "
                    "Linux/macOS/Windows, x86-64 и ARM64.")
    ap.add_argument("path", nargs="?",
                    help="путь к бинарнику agy (по умолчанию ищется автоматически)")
    ap.add_argument("--check", action="store_true", help="только показать состояние")
    ap.add_argument("--restore", action="store_true", help="снять патч")
    ap.add_argument("--quiet", action="store_true",
                    help="молчать, если патч уже на месте (для автопатча)")
    a = ap.parse_args()

    path = a.path or autodetect()
    path = os.path.abspath(os.path.expanduser(path))
    if not os.path.isfile(path):
        sys.exit(f"нет файла: {path}")

    with open(path, "rb") as f:
        data = f.read()

    try:
        arch, fmt = detect_arch(data)
    except ValueError as e:
        sys.exit(f"{path}: {e}")

    say = (lambda *x: None) if a.quiet else print
    say(f"файл:    {path}")
    say(f"формат:  {fmt}, {arch}, {len(data)} байт")
    say(f"sha256:  {sha256(path)[:16]}…")

    found = scan(data, arch)
    missing = [sid for sid, _d, stock, patched, _l in found
               if len(stock) + len(patched) != 1]
    for sid, desc, stock, patched, _l in found:
        if len(stock) == 1:
            state, off = "стоковая", stock[0]
        elif len(patched) == 1:
            state, off = "пропатчена", patched[0]
        else:
            state, off = f"не найдена ({len(stock)}/{len(patched)})", None
        at = f" @0x{off:X}" if off is not None else ""
        say(f"  {sid:9} {desc:44} {state}{at}")

    if missing:
        print(f"площадки не найдены однозначно: {missing}. Версия изменилась — "
              f"нужна новая сигнатура (см. README). Файл не изменён.", file=sys.stderr)
        return 1

    if a.restore:
        return do_restore(path, data, arch, found, say)

    todo = [(sid, off) for sid, _d, stock, patched, _l in found
            if len(stock) == 1 for off in stock]
    if not todo:
        say("уже пропатчено: " + ", ".join(
            f"{sid} @0x{found_off:X}"
            for sid, _d, _s, patched, _l in found for found_off in patched))
        return 0

    rec = {"version": 1, "arch": arch, "format": fmt, "sites": []}
    for sid, off in todo:
        ln = next(l for s, _d, _s, _p, l in found if s == sid)
        new = build_patch(data, sid, off)
        old = data[off:off + ln]
        say(f"  {sid}: 0x{off:X}  {old.hex(' ')}  ->  {new.hex(' ')}")
        rec["sites"].append({"id": sid, "offset": off,
                             "original": old.hex(), "patched": new.hex()})

    if a.check:
        say("режим --check: файл не изменён")
        return 0

    buf = bytearray(data)
    for sid, off in todo:
        new = build_patch(data, sid, off)
        buf[off:off + len(new)] = new

    # sidecar нужен для точного откатa на arm64: там обе инструкции перезаписываются
    with open(sidecar_path(path), "w") as f:
        json.dump(rec, f, indent=1)

    write_atomic(path, buf)
    say(f"готово. новый sha256={sha256(path)[:16]}…")
    msg = resign_macos(path)
    if msg:
        say(f"подпись: {msg}")
    return 0


def do_restore(path, data, arch, found, say):
    sc = sidecar_path(path)
    rec = None
    if os.path.isfile(sc):
        try:
            with open(sc) as f:
                rec = json.load(f)
        except (OSError, ValueError):
            rec = None

    done = []
    buf = bytearray(data)
    if rec and rec.get("arch") == arch:
        for s in rec["sites"]:
            off, sid = s["offset"], s["id"]
            patched = bytes.fromhex(s["patched"])
            if bytes(buf[off:off + len(patched)]) != patched:
                print(f"  {sid}: байты не совпадают с записанным патчем — пропущено",
                      file=sys.stderr)
                continue
            orig = bytes.fromhex(s["original"])
            buf[off:off + len(orig)] = orig
            say(f"  снят {sid} @0x{off:X}")
            done.append(sid)
        if not done:
            print("sidecar есть, но откатывать нечего", file=sys.stderr)
            return 1
    else:
        for sid, _d, stock, patched, ln in found:
            if len(patched) != 1:
                continue
            off = patched[0]
            orig = computed_restore(buf, sid, off, ln)
            if orig is None:
                print(f"  {sid}: откат требует sidecar (исходные байты не "
                      f"вычисляются) — пропущено", file=sys.stderr)
                continue
            buf[off:off + len(orig)] = orig
            say(f"  снят {sid} @0x{off:X} (вычислено)")
            done.append(sid)
        if not done:
            print("файл не пропатчен — откатывать нечего")
            return 0

    write_atomic(path, buf)
    if os.path.isfile(sc):
        os.unlink(sc)
    say(f"готово, sha256={sha256(path)[:16]}…")
    msg = resign_macos(path)
    if msg:
        say(f"подпись: {msg}")
    return 0


def autodetect():
    """Ищет бинарник agy там, куда его ставит официальный установщик."""
    name = "agy.exe" if os.name == "nt" else "agy"
    cands = []
    which = shutil.which(name)
    if which:
        cands.append(which)
    home = os.path.expanduser("~")
    if os.name == "nt":
        for root in (os.environ.get("LOCALAPPDATA"), os.environ.get("PROGRAMFILES"),
                     os.environ.get("PROGRAMFILES(X86)")):
            if not root:
                continue
            cands += [os.path.join(root, "Programs", "antigravity-cli", name),
                      os.path.join(root, "antigravity-cli", name),
                      os.path.join(root, "Programs", "antigravity", name)]
    else:
        cands += [os.path.join(d, name) for d in (
            os.path.join(home, ".local", "bin"), os.path.join(home, "bin"),
            "/usr/local/bin", "/opt/homebrew/bin", "/usr/bin")]
    cands.append(os.path.join(home, ".gemini", "bin", name))
    for c in cands:
        if c and os.path.isfile(c) and os.access(c, os.R_OK):
            return c
    sys.exit("не нашёл бинарник agy — укажите путь аргументом")


if __name__ == "__main__":
    sys.exit(main())
