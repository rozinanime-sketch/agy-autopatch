#!/usr/bin/env python3
"""agpatch — снимает клиентские проверки региона/eligibility в Antigravity CLI (agy).

Работает с бинарником любой платформы: Linux (glibc и musl), macOS, Windows,
на x86-64 и ARM64. Патчер не запускает agy и не требует wine — он правит байты.

КАК ОН ПЕРЕЖИВАЕТ ОБНОВЛЕНИЯ. Жёсткие байтовые сигнатуры ломаются, когда Google
меняет регистр или сдвигает стек (`mov rdx,[rsp+0x70]` → `[rsp+0x78]` между
1.5.18 и 1.5.22). Поэтому поиск двухступенчатый:

  1. в бинарнике разбирается таблица символов Go (pclntab) — она есть во всех
     сборках и не зависит от версии;
  2. по ИМЕНИ функции находятся её границы, и шаблон ищется только внутри тела.

Площадки ищутся в `authclient.(*PersonalAuthValidator).Validate` /
`authclient.checkEnterpriseOnboarding` и в `backend.(*ServerBackend).handleAuthResult.func1`.
Внутри функции шаблон короткий (`cmp byte [reg+8],0` + условный переход), а
регистр и смещение читаются из самих байтов — поэтому патч пишет в то же поле,
которое проверял оригинал. Если pclntab не разобран (неизвестная упаковка),
патчер откатывается на длинные байтовые сигнатуры по всему файлу.

Снимаются две проверки:

  1. hasValidAuth / PersonalAuthValidator — флаг «регион валиден» ставится в true;
  2. handleAuthResult (появилась в 1.5.18) — сессия больше не отбрасывается
     с сообщением «Account ineligible: ... not currently available in your location».

ЧЕГО ПАТЧ НЕ ДЕЛАЕТ: не обходит серверную геолокацию. Gemini-модели всё равно
отвечают 400 «User location is not supported for the API use.» — это решение
принимается на стороне Google по IP. Claude и gpt-oss после патча работают.

Проверено на 1.5.18 и 1.5.22, все восемь сборок: linux_amd64, linux_amd64_musl,
linux_arm64, linux_arm64_musl, darwin_amd64, darwin_arm64, windows_amd64,
windows_arm64 — по одной площадке каждого вида, цикл «патч → откат» побайтово.
"""
import argparse
import glob
import hashlib
import io
import itertools
import json
import mmap
import os
import re
import shutil
import struct
import subprocess
import sys
import time

VERSION = "1.4.4"
SIDECAR_SUFFIX = ".agpatch.json"


# ══════════════════════════════════════════════════════════════════════════
#  Площадки
# ══════════════════════════════════════════════════════════════════════════
# Каждая площадка — потомок Site и знает о себе всё: где искать, какие байты
# писать, какие восстанавливать. Выбор поведения — виртуальный вызов, а не
# цепочка if/elif по строковому id.


class Site:
    """Одна проверка в бинарнике: поиск, патч, откат."""

    id = ""            # короткое имя для отчёта и sidecar
    desc = ""          # что это за проверка, для --check
    length = 0         # сколько байт занимает площадка
    family = None      # регэксп по имени Go-функции (если ищем по символам)
    isa = "x64"        # как читать инструкции на этой площадке

    stock = None       # длинная сигнатура по всему файлу
    patched = None     # та же площадка после патча
    at = 0             # смещение самой площадки внутри сигнатуры
    inner = None       # короткая сигнатура внутри тела функции
    inner_patched = None
    optional = False   # площадка есть только в новых версиях agy
    prefix = 0         # с какого байта тела начинается inner (0 — с начала)
    # Смысл площадки: последовательность инструкций, которую обязан увидеть
    # декодер. Байтовая сигнатура доказывает «здесь ровно эти байты», смысл —
    # «здесь ровно эта проверка». Проверяется в отчёте и перед записью файла.
    means = ()             # ожидаемые инструкции в стоковом виде
    means_patched = ()     # ожидаемые инструкции после патча

    def locate(self, data, syms):
        """(смещения стоковых, смещения пропатченных, каким способом искали).

        Сначала по именам функций: шаблон ищется только в их телах, поэтому
        он может быть коротким и не зависеть от соседних инструкций. Если
        pclntab не разобран или имён не нашлось — длинная сигнатура по файлу.
        """
        stock, patched, mode = [], [], "по шаблону"
        sym_mode = None
        if syms.ok and self.family:
            ids = syms.families(self.family)
            mode = f"по символам ({len(ids)} функц.)"
            sym_mode = mode
            for i in ids:
                start, size = syms.body(i)
                if size <= 0:
                    continue
                seg = data[start:start + size]
                stock += [start + self.prefix + m.start()
                          for m in self.inner.finditer(seg[self.prefix:])]
                patched += [start + self.prefix + m.start()
                            for m in self.inner_patched.finditer(seg[self.prefix:])]
        if (not stock and not patched and self.stock is not None
                and not (self.optional and syms.ok)):
            stock = [m.start() + self.at for m in self.stock.finditer(data)]
            patched = [m.start() + self.at for m in self.patched.finditer(data)]
            if sym_mode is None:
                mode = "по шаблону"
            elif stock or patched:
                mode = f"{sym_mode}, запасной шаблон"
            else:
                # Строка «по шаблону» одна скрывала бы, что символы уже были
                # опрошены и функция на месте — важно при разборе жалоб.
                mode = f"{sym_mode}, по шаблону пусто"
        return stock, patched, mode

    def patch(self, data, off):
        """Байты патча; регистр и смещение берутся из оригинала."""
        raise NotImplementedError

    def restore(self, data, off):
        """Исходные байты, вычисленные из патченых; None — нужен sidecar."""
        return None


class X64HasValidAuth(Site):
    """test rbx,rbx ; jne fail ; cmp byte [reg+8],0 ; je fail.

    Между 1.5.18 и 1.5.22 хвост сдвинулся ([rsp+0x70] → [rsp+0x78]), поэтому
    в длинной сигнатуре хвост записан как [0x70|0x78].
    В 1.6.6 компилятор вставил между cmp и je двухбайтный nop `66 90`:
    `80 78 08 00 66 90 74 47` вместо `80 78 08 00 74 3a`. Смысл тот же,
    меняется только длина площадки (8 вместо 6).
    """

    id = "x64_s1"
    desc = "hasValidAuth (PersonalAuthValidator.Validate)"
    length = 6             # форма до 1.6.6; вариант 1.6.6 — 8 байт
    family = re.compile(
        r"authclient\.\(\*PersonalAuthValidator\)\.Validate$"
        r"|authclient\.checkEnterpriseOnboarding$")
    at = 5
    stock = re.compile(
        rb"\x48\x85\xdb\x75.\x80\x78\x08\x00\x74."
        rb"\x48\x8b\x54\x24[\x70\x78]\x48\x89\x50", re.S)
    patched = re.compile(
        rb"\x48\x85\xdb\x75.\xc6\x40\x08\x01\x90\x90"
        rb"\x48\x8b\x54\x24[\x70\x78]\x48\x89\x50", re.S)
    inner = re.compile(rb"\x80[\x78-\x7f]\x08\x00(?:\x66\x90)?\x74.")
    # Длинный вариант (1.6.6) обязан идти первым: у короткой формы после
    # nop идёт `48 8b ...`, а не ещё два nop, так что перекрытия нет.
    inner_patched = re.compile(
        rb"\xc6[\x40-\x47]\x08\x01(?:\x90\x90\x90\x90|\x90\x90)")
    means = (r"cmp byte \[r\w+\+0x8\], 0x0", r"je [+-]\d+")
    means_patched = (r"mov byte \[r\w+\+0x8\], 0x1",)

    @staticmethod
    def _reg(data, off):
        # ModRM 0x78..0x7F: 0x78 = 0x40|reg, где reg = rax..rdi
        return data[off + 1] & 0x07

    def patch(self, data, off):
        # cmp byte [reg+8],0 ; [66 90] ; je -> mov byte [reg+8],1 ; nop...
        # Длина патча равна длине места: с nop между cmp и je (1.6.6)
        # площадка 8 байт, без него (до 1.6.6) — 6.
        head = bytes([0xC6, 0x40 | self._reg(data, off), 0x08, 0x01])
        if data[off + 4:off + 6] == b"\x66\x90":
            return head + b"\x90" * 4
        return head + b"\x90" * 2

    def restore(self, data, off):
        if data[off + 4:off + 8] == b"\x90" * 4:
            # В длинной форме при патче утеряна цель je: смещение перехода
            # стёрто, а взять его неоткуда (в короткой форме цель читается
            # из предшествующего jne). Такая площадка снимается по sidecar.
            return None
        reg = self._reg(data, off)
        fail = off + data[off - 1]           # цель jne стоит перед площадкой
        je = (fail - (off + 6)) & 0xFF
        return bytes([0x80, 0x78 | reg, 0x08, 0x00, 0x74, je])


class X64Eligibility(Site):
    """test rax,rax ; jne ; test rcx,rcx ; je good ;
    cmp byte [reg+8],0 ; jne good ; mov rax,rcx."""

    id = "x64_s2"
    desc = "eligibility (handleAuthResult.func1)"
    length = 10
    family = re.compile(r"backend\.\(\*ServerBackend\)\.handleAuthResult\.func1$")
    at = 18
    stock = re.compile(
        rb"\x48\x85\xc0\x0f\x85....\x48\x85\xc9\x0f\x84...."
        rb"\x80\x79\x08\x00\x0f\x85....\x48\x89\xc8", re.S)
    patched = re.compile(
        rb"\x48\x85\xc0\x0f\x85....\x48\x85\xc9\x0f\x84...."
        rb"\xc6\x41\x08\x01\xe9....\x90\x48\x89\xc8", re.S)
    inner = re.compile(rb"\x80[\x79-\x7f]\x08\x00\x0f\x85")
    inner_patched = re.compile(rb"\xc6[\x41-\x47]\x08\x01")
    means = (r"cmp byte \[r\w+\+0x8\], 0x0", r"jne [+-]\d+", r"mov rax, rcx")
    means_patched = (r"mov byte \[r\w+\+0x8\], 0x1", r"jmp [+-]\d+",
                     r"mov rax, rcx")

    @staticmethod
    def _reg(data, off):
        return data[off + 1] & 0x07

    def patch(self, data, off):
        # jne good (rel32) -> короткий безусловный прыжок на тот же адрес:
        # mov byte [reg+8],1 ; jmp good ; nop
        disp = int.from_bytes(data[off + 6:off + 10], "little", signed=True)
        rel = (disp + 1) & 0xFFFFFFFF
        return (bytes([0xC6, 0x40 | self._reg(data, off), 0x08, 0x01, 0xE9])
                + rel.to_bytes(4, "little") + b"\x90")

    def restore(self, data, off):
        reg = self._reg(data, off)
        rel = int.from_bytes(data[off + 5:off + 9], "little", signed=True)
        je = (rel - 1) & 0xFFFFFFFF
        return (bytes([0x80, 0x78 | reg, 0x08, 0x00, 0x0F, 0x85])
                + je.to_bytes(4, "little"))


class ArmHasValidAuth(Site):
    """ldrb wN,[xR,#imm] ; tbz wN,#0,skip ; ldp/stp хвост."""

    id = "arm64_a1"
    desc = "hasValidAuth (arm64)"
    length = 8
    family = X64HasValidAuth.family      # те же имена функций, что и на x64
    at = 0
    stock = re.compile(
        rb"\x03\x20\x40\x39[\x03\x23\x43\x63\x83\xa3\xc3\xe3].[\x00-\x07]\x36"
        rb"\xe3\x13\x48\xa9\x03\x10\x06\xa9", re.S)
    patched = re.compile(
        rb"\x23\x00\x80\x52\x03\x20\x00\x39"
        rb"\xe3\x13\x48\xa9\x03\x10\x06\xa9", re.S)
    inner = re.compile(rb".\x20\x40\x39..[\x00-\x07]\x36", re.S)
    inner_patched = re.compile(rb".\x00\x80\x52.\x20\x00\x39", re.S)
    isa = "arm64"
    # ldrb читает ФЛАГ (на байт), tbz проверяет его нулевой бит. Патч меняет
    # чтение на запись единицы: то же место, но смысл обратный.
    means = (r"ldrb w\d+, \[x\d+, #0x[0-9a-f]+\]", r"tbz w\d+, #0x0, [+-]\d+")
    means_patched = (r"movz w\d+, #0x1", r"strb w\d+, \[x\d+, #0x[0-9a-f]+\]")

    def patch(self, data, off):
        # ldrb wN,[xR,#imm] разбирается на поля и собирается обратно как
        # movz wN,#1 ; strb wN,[xR,#imm] — смена регистра или поля не сломает.
        ldrb = int.from_bytes(data[off:off + 4], "little")
        w = ldrb & 0x1F
        rn = (ldrb >> 5) & 0x1F
        imm = (ldrb >> 10) & 0xFFF
        mov = 0x52800000 | (1 << 5) | w
        strb = 0x39000000 | (imm << 10) | (rn << 5) | w
        return mov.to_bytes(4, "little") + strb.to_bytes(4, "little")

    def restore(self, data, off):
        # tbz-дисплейсмент перезаписан и не восстанавливается вычислением
        return None


class ArmEligibility(Site):
    """ldrb wN,[x0,#8] ; tbnz wN,#0,eligible ; bl IneligibilityFromResult."""

    id = "arm64_a2"
    desc = "eligibility (arm64)"
    length = 4
    family = X64Eligibility.family
    at = 0
    stock = re.compile(
        rb"\x02\x20\x40\x39[\x02\x22\x42\x62\x82\xa2\xc2\xe2].[\x00-\x07]\x37"
        rb"...[\x94-\x97]\xe0\x87\x0e\xa9\xe2\x8f\x0f\xa9"
        rb"\xe4\x97\x10\xa9\xe6\x9f\x11\xa9", re.S)
    patched = re.compile(
        rb"\x22\x00\x80\x52[\x02\x22\x42\x62\x82\xa2\xc2\xe2].[\x00-\x07]\x37"
        rb"...[\x94-\x97]\xe0\x87\x0e\xa9\xe2\x8f\x0f\xa9"
        rb"\xe4\x97\x10\xa9\xe6\x9f\x11\xa9", re.S)
    inner = re.compile(rb".\x20\x40\x39..[\x00-\x07]\x37", re.S)
    inner_patched = re.compile(rb".\x00\x80\x52..[\x00-\x07]\x37", re.S)
    isa = "arm64"
    means = (r"ldrb w\d+, \[x0, #0x8\]", r"tbnz w\d+, #0x0, [+-]\d+")
    means_patched = (r"movz w\d+, #0x1",)

    def patch(self, data, off):
        w = data[off] & 0x1F
        return (0x52800000 | (1 << 5) | w).to_bytes(4, "little")   # movz wN,#1

    def restore(self, data, off):
        # ldrb wN,[x0,#8]: rn=0 и imm=8 зашиты в базу, номер регистра — в патче
        w = data[off] & 0x1F
        return (0x39402000 | w).to_bytes(4, "little")


class X64UnifiedLoginFlag(Site):
    """unifiedLoginFlow.usesLoginPlanSelection — константа true."""

    id = "x64_u1"
    desc = "usesLoginPlanSelection (true)"
    length = 5
    optional = True
    family = re.compile(r"authclient\.unifiedLoginFlow\.usesLoginPlanSelection$")
    inner = re.compile(rb"\xb8\x01\x00\x00\x00\xc3")
    inner_patched = re.compile(rb"\x31\xc0\x90\x90\x90\xc3")
    # nop-ы не входят в смысл: их число — договорённость о длине, а не логика
    means = ("mov eax, 0x1", "ret")
    means_patched = ("xor eax, eax", "ret")

    def patch(self, data, off):
        return b"\x31\xc0\x90\x90\x90"          # xor eax,eax; nop; nop; nop

    def restore(self, data, off):
        return b"\xb8\x01\x00\x00\x00"          # mov eax,1


class X64UnifiedLoginMethod(Site):
    """(*unifiedLoginFlow).usesLoginPlanSelection — возвращает true."""

    id = "x64_u2"
    desc = "usesLoginPlanSelection (method)"
    length = 7
    optional = True
    family = re.compile(
        r"authclient\.\(\*unifiedLoginFlow\)\.usesLoginPlanSelection$")
    inner = re.compile(rb"\xb8\x01\x00\x00\x00\x5d\xc3")
    inner_patched = re.compile(rb"\x31\xc0\x5d\xc3\x90\x90\x90")
    means = ("mov eax, 0x1", "pop rbp", "ret")
    means_patched = ("xor eax, eax", "pop rbp", "ret")

    def patch(self, data, off):
        return b"\x31\xc0\x5d\xc3\x90\x90\x90"  # xor eax,eax; pop rbp; ret; nop3

    def restore(self, data, off):
        return b"\xb8\x01\x00\x00\x00\x5d\xc3"  # mov eax,1; pop rbp; ret


class X64CheckFreeTier(Site):
    """checkFreeTierEligibility — отдаёт ошибку про free-tier."""

    id = "x64_u3"
    desc = "checkFreeTierEligibility"
    length = 8
    optional = True
    family = re.compile(r"authclient\.checkFreeTierEligibility$")
    inner = re.compile(rb"\x4c\x8d\xa4\x24\x68\xff\xff\xff")
    inner_patched = re.compile(rb"\x31\xc0\xc3\x90\x90\x90\x90\x90")
    means = (r"lea r12, \[rsp-0x[0-9a-f]+\]",)
    means_patched = ("xor eax, eax", "ret")

    def patch(self, data, off):
        return b"\x31\xc0\xc3\x90\x90\x90\x90\x90"  # xor eax,eax; ret; nop5

    def restore(self, data, off):
        return b"\x4c\x8d\xa4\x24\x68\xff\xff\xff"  # lea r12,[rsp-0x98]


class X64ValidateConsumerPlan(Site):
    """ValidateConsumerPlan — ошибка ProbeConsumerAccess обходится как успех."""

    id = "x64_u4"
    desc = "ValidateConsumerPlan (probe)"
    length = 9
    optional = True
    family = re.compile(r"authclient\.ValidateConsumerPlan$")
    prefix = 5
    inner = re.compile(rb"\x48\x85\xc0\x0f\x84\x86\x00\x00\x00")
    inner_patched = re.compile(rb"\x48\x85\xc0\xe9\x87\x00\x00\x00\x90")
    means = ("test rax, rax", r"je [+-]\d+")
    means_patched = ("test rax, rax", r"jmp [+-]\d+")

    def patch(self, data, off):
        disp = int.from_bytes(data[off + 5:off + 9], "little", signed=True)
        return (b"\x48\x85\xc0\xe9" + (disp + 1).to_bytes(4, "little")
                + b"\x90")                      # je -> jmp на успех

    def restore(self, data, off):
        rel = int.from_bytes(data[off + 4:off + 8], "little", signed=True)
        return b"\x48\x85\xc0\x0f\x84" + (rel - 1).to_bytes(4, "little")


class X64HasEligibilityBlock(Site):
    """store.(*Store).HasEligibilityBlock — всегда false."""

    id = "x64_u5"
    desc = "HasEligibilityBlock (false)"
    length = 5
    optional = True
    family = re.compile(r"store\.\(\*Store\)\.HasEligibilityBlock$")
    inner = re.compile(rb"\x48\x85\xc0\x74\x1f")
    inner_patched = re.compile(rb"\x31\xc0\xc3\x90\x90")
    means = ("test rax, rax", r"je [+-]\d+")
    means_patched = ("xor eax, eax", "ret")

    def patch(self, data, off):
        return b"\x31\xc0\xc3\x90\x90"

    def restore(self, data, off):
        return b"\x48\x85\xc0\x74\x1f"


class X64ShouldStartUnifiedPlanSelection(Site):
    """store.(*Store).ShouldStartUnifiedPlanSelection — всегда false."""

    id = "x64_u6"
    desc = "ShouldStartUnifiedPlanSelection"
    length = 5
    optional = True
    family = re.compile(
        r"store\.\(\*Store\)\.ShouldStartUnifiedPlanSelection$")
    inner = re.compile(rb"\x48\x85\xc0\x74\x34")
    inner_patched = re.compile(rb"\x31\xc0\xc3\x90\x90")
    means = ("test rax, rax", r"je [+-]\d+")
    means_patched = ("xor eax, eax", "ret")

    def patch(self, data, off):
        return b"\x31\xc0\xc3\x90\x90"

    def restore(self, data, off):
        return b"\x48\x85\xc0\x74\x34"


SITES = {
    "x64": [X64HasValidAuth(), X64Eligibility(), X64UnifiedLoginFlag(),
            X64UnifiedLoginMethod(), X64CheckFreeTier(),
            X64ValidateConsumerPlan(), X64HasEligibilityBlock(),
            X64ShouldStartUnifiedPlanSelection()],
    "arm64": [ArmHasValidAuth(), ArmEligibility()],
}


# ══════════════════════════════════════════════════════════════════════════
#  Смысл площадки, а не только совпадение байтов
# ══════════════════════════════════════════════════════════════════════════
# Байтовая сигнатура отвечает на вопрос «лежат ли здесь ровно эти байты».
# На вопрос «та ли это инструкция» она не отвечает: другой регистр, лишний
# nop или переставленные операнды дают другие байты при том же смысле. А
# путь «по шаблону» (когда pclntab не разобран) вообще не знает, что перед
# ним код, а не данные.
#
# Поэтому у каждой площадки объявлен ещё и СМЫСЛ — последовательность
# инструкций, которую обязан увидеть декодер. Декодер намеренно крошечный:
# разбираются только формы, которые встречаются в площадках и рядом с ними,
# а на любой незнакомый опкод он отвечает None — отказом, а не догадкой.
# Площадку, смысл которой не подтвердился, патчер не трогает: писать байты
# в место, которое не понято, хуже, чем остановиться и сказать об этом.

_X64_R64 = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
_X64_R32 = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
            "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d")


def _disp(v):
    """Смещение в виде, который читает и человек, и регулярка."""
    return f"+0x{v:x}" if v >= 0 else f"-0x{-v:x}"


def _x64_insn(data, off):
    """(текст, длина) для знакомых форм x86-64; None — форма незнакома."""
    if off + 2 > len(data):
        return None
    b0, b1 = data[off], data[off + 1]

    if b0 == 0x90:
        return "nop", 1
    # Префиксный nop 66 90: компилятор Go ставит его перед ветвлением
    # (в 1.6.6 — между cmp и je в x64_s1). Это nop, а не инструкция.
    if b0 == 0x66 and b1 == 0x90:
        return "nop", 2
    if b0 == 0xC3:
        return "ret", 1
    if b0 == 0xCC:
        return "int3", 1
    if b0 == 0x55:
        return "push rbp", 1
    if b0 == 0x5D:
        return "pop rbp", 1
    # Ветвления печатаем относительным смещением: абсолютный адрес тут не
    # нужен, а база для него как раз и под вопросом.
    if b0 in (0x74, 0x75, 0xEB):
        rel = int.from_bytes(data[off + 1:off + 2], "little", signed=True)
        mnem = {0x74: "je", 0x75: "jne", 0xEB: "jmp"}[b0]
        return f"{mnem} {rel:+d}", 2
    if b0 == 0xE9 and off + 5 <= len(data):
        rel = int.from_bytes(data[off + 1:off + 5], "little", signed=True)
        return f"jmp {rel:+d}", 5
    if b0 == 0x0F and off + 6 <= len(data) and b1 in (0x84, 0x85):
        rel = int.from_bytes(data[off + 2:off + 6], "little", signed=True)
        return f"{'je' if b1 == 0x84 else 'jne'} {rel:+d}", 6
    # Длинный nop (0f 1f /0): встречается в прологах Go между инструкциями.
    if b0 == 0x0F and b1 == 0x1F and off + 3 <= len(data):
        mod = data[off + 2] >> 6
        if mod == 3:
            return None
        size = 3 + (1 if mod == 1 else 4 if mod == 2 else 0)
        if off + size > len(data):
            return None
        return "nop", size

    if b0 == 0x48 and off + 3 <= len(data):
        b2 = data[off + 2]
        if b1 in (0x89, 0x01) and b2 >= 0xC0:      # mov / add r64, r64
            return (f"{'mov' if b1 == 0x89 else 'add'} "
                    f"{_X64_R64[b2 & 7]}, {_X64_R64[(b2 >> 3) & 7]}"), 3
        if b1 == 0x85 and b2 >= 0xC0:              # test r64, r64
            r = _X64_R64[b2 & 7]
            return f"test {r}, {r}", 3
        if b1 in (0x31, 0x33) and b2 >= 0xC0:      # xor r64, r64
            r = _X64_R64[b2 & 7]
            return f"xor {r}, {r}", 3
        if b1 == 0x83 and b2 == 0xEC and off + 4 <= len(data):
            return f"sub rsp, 0x{data[off + 3]:x}", 4
        if b1 == 0x81 and b2 == 0xEC and off + 7 <= len(data):
            imm = int.from_bytes(data[off + 3:off + 7], "little")
            return f"sub rsp, 0x{imm:x}", 7
        # mov r64, [rsp+disp8] через SIB: index нет, base = rsp
        if b1 == 0x8B and off + 5 <= len(data) \
                and (b2 >> 6) == 1 and (b2 & 7) == 4:
            sib = data[off + 3]
            if (sib & 7) == 4 and ((sib >> 3) & 7) == 4:
                return (f"mov {_X64_R64[(b2 >> 3) & 7]}, "
                        f"[rsp{_disp(data[off + 4])}]"), 5
        return None

    # cmp r64, [r14+disp8] — проверка стека в прологе Go.
    if b0 == 0x49 and b1 == 0x3B and off + 4 <= len(data):
        modrm = data[off + 2]
        if (modrm >> 6) == 1:
            return (f"cmp {_X64_R64[(modrm >> 3) & 7]}, "
                    f"[{_X64_R64[(modrm & 7) + 8]}{_disp(data[off + 3])}]"), 4
        return None

    # lea r12, [rsp+disp32]
    if (b0, b1) == (0x4C, 0x8D) and off + 8 <= len(data) \
            and data[off + 2] == 0xA4 and data[off + 3] == 0x24:
        disp = int.from_bytes(data[off + 4:off + 8], "little", signed=True)
        return f"lea r12, [rsp{_disp(disp)}]", 8

    # Без REX: test / xor r32, r32
    if b0 == 0x85 and b1 >= 0xC0:
        r = _X64_R32[b1 & 7]
        return f"test {r}, {r}", 2
    if b0 in (0x31, 0x33) and b1 >= 0xC0:
        r = _X64_R32[b1 & 7]
        return f"xor {r}, {r}", 2

    # mov r32, imm32 — форма константы true
    if 0xB8 <= b0 <= 0xBF and off + 5 <= len(data):
        imm = int.from_bytes(data[off + 1:off + 5], "little")
        return f"mov {_X64_R32[b0 - 0xB8]}, 0x{imm:x}", 5

    # cmp r/m8, imm8
    if b0 == 0x80 and off + 4 <= len(data):
        modrm = data[off + 1]
        if (modrm >> 6) == 1 and ((modrm >> 3) & 7) == 7:
            return (f"cmp byte [{_X64_R64[modrm & 7]}"
                    f"{_disp(data[off + 2])}], 0x{data[off + 3]:x}"), 4
        return None

    # mov r/m8, imm8
    if b0 == 0xC6 and off + 4 <= len(data):
        modrm = data[off + 1]
        if (modrm >> 6) == 1 and ((modrm >> 3) & 7) == 0:
            return (f"mov byte [{_X64_R64[modrm & 7]}"
                    f"{_disp(data[off + 2])}], 0x{data[off + 3]:x}"), 4
        return None

    return None


def _arm64_insn(data, off):
    """(текст, длина) для знакомых форм AArch64; None — форма незнакома."""
    if off + 4 > len(data):
        return None
    w = int.from_bytes(data[off:off + 4], "little")
    if w == 0xD65F03C0:
        return "ret", 4
    if (w & 0xFFC00000) == 0x39400000:            # ldrb wt, [xn, #imm]
        return (f"ldrb w{w & 0x1F}, [x{(w >> 5) & 0x1F}, "
                f"#0x{(w >> 10) & 0xFFF:x}]"), 4
    if (w & 0xFFC00000) == 0x39000000:            # strb wt, [xn, #imm]
        return (f"strb w{w & 0x1F}, [x{(w >> 5) & 0x1F}, "
                f"#0x{(w >> 10) & 0xFFF:x}]"), 4
    if (w & 0x7F800000) == 0x52800000:            # movz wt, #imm16
        return f"movz w{w & 0x1F}, #0x{(w >> 5) & 0xFFFF:x}", 4
    if (w & 0x7E000000) == 0x36000000:            # tbz / tbnz
        raw = (w >> 5) & 0x3FFF
        disp = raw << 2
        if raw & 0x2000:
            disp -= 0x8000
        mnem = "tbnz" if (w >> 24) & 1 else "tbz"
        return f"{mnem} w{w & 0x1F}, #0x{(w >> 19) & 0x1F:x}, {disp:+d}", 4
    return None


def decode_run(site, data, off, limit):
    """До `limit` значимых инструкций площадки; nop не считается.

    None — если на пути попалась незнакомая форма: частичный разбор нельзя
    выдавать за подтверждение смысла.
    """
    one = _arm64_insn if site.isa == "arm64" else _x64_insn
    out, cur = [], off
    for _ in range(limit * 2 + 4):
        if len(out) >= limit:
            break
        r = one(data, cur)
        if r is None:
            return None
        text, size = r
        cur += size
        if text != "nop":
            out.append(text)
    return out


def meaning_failure(site, data, off, patched):
    """None, если смысл подтверждён; иначе — чем именно он не сошёлся."""
    specs = site.means_patched if patched else site.means
    if not specs:
        return None
    decoded = decode_run(site, data, off, len(specs))
    if decoded is None:
        return "декодер не понял инструкцию на месте площадки"
    if len(decoded) < len(specs):
        return f"инструкций меньше ожидаемого: {len(decoded)} из {len(specs)}"
    for i, pattern in enumerate(specs):
        if not re.fullmatch(pattern, decoded[i]):
            return (f"#{i + 1}: ожидалось «{pattern}», "
                    f"декодировано «{decoded[i]}»")
    return None


# ══════════════════════════════════════════════════════════════════════════
#  Self-test: матрица проверок под --check
# ══════════════════════════════════════════════════════════════════════════
# Отдельный вопрос — «правильная ли база выбрана». Ошибка в базе сдвигает
# ВСЕ тела функций на одну и ту же величину, поэтому площадки могут найтись
# в чужих телах и всё равно совпасть по байтам. Проверяем независимыми
# способами: база обязана попадать в секцию кода, все тела — лежать внутри
# .text, а если известны оба источника базы (pcHeader и moduledata) — они
# обязаны совпасть. Плюс смысл площадок и однозначность их поиска.


def selftest(data, syms, found):
    """[(критично, ок, имя, подробность)] — матрица для --check."""
    out = []
    if not syms.ok:
        # Не критично: без таблицы остаётся путь «по шаблону», и он рабочий.
        # Но человек должен видеть, что проверок стало меньше.
        out.append((False, False, "pclntab",
                    "не разобран: база и границы функций не проверяемы"))
    else:
        end = syms.foff + max(syms.text_size, 1)
        out.append((False, True, "pclntab",
                    f"{syms.nfunc} функций, база 0x{syms.base:X}"))
        out.append((True, syms.foff <= syms.base < end, "база в секции кода",
                    f"0x{syms.base:X} при .text 0x{syms.foff:X}–0x{end:X}"))
        if syms.hdr_base is not None and syms.md_base is not None:
            out.append((True, syms.hdr_base == syms.md_base,
                        "база из двух источников",
                        f"pcHeader 0x{syms.hdr_base:X}, "
                        f"moduledata 0x{syms.md_base:X}"))
        elif syms.hdr_base is not None:
            out.append((False, True, "база из одного источника",
                        f"только pcHeader 0x{syms.hdr_base:X}"))
        else:
            out.append((False, True, "база из одного источника",
                        f"только moduledata 0x{syms.md_base:X}"
                        if syms.md_base is not None
                        else "не найдена, взят .text"))
        bad = syms.bodies_outside_text()
        out.append((True, bad == 0, "тела внутри .text",
                    "все" if not bad else f"{bad} тел вне .text"))
        out.append((False, syms.names_ok, "имена в таблице",
                    "выборка разрешилась" if syms.names_ok
                    else "выборка не разрешилась"))

    missing = [f.site.id for f in found if f.total != 1]
    out.append((True, not missing, "площадки однозначны",
                f"{len(found)}/{len(found)}" if not missing
                else "не найдены: " + ", ".join(missing)))

    checked, wrong = 0, []
    for f in found:
        off = f.offset
        if off is None or not (f.site.means or f.site.means_patched):
            continue
        checked += 1
        why = meaning_failure(f.site, data, off, bool(f.patched))
        if why:
            wrong.append(f"{f.site.id}: {why}")
    out.append((True, not wrong, "смысл площадок",
                f"{checked} проверено" if not wrong else "; ".join(wrong)))
    return out


def print_selftest(say, checks):
    """Печать матрицы; возвращает число критичных отказов."""
    say("self-test:")
    hard = 0
    for critical, ok, name, detail in checks:
        if critical and not ok:
            hard += 1
        mark = "ok" if ok else ("ОТКАЗ" if critical else "предупр.")
        say(f"  {mark:8} {name}: {detail}")
    passed = sum(1 for _c, ok, _n, _d in checks if ok)
    say(f"  итог: {passed}/{len(checks)}"
        + (f", критичных отказов {hard}" if hard else ", критичных отказов нет"))
    return hard


def sites_meaning_gate(data, found, say):
    """Остановить патч, если смысл найденной площадки не подтвердился."""
    for f in found:
        off = f.offset
        if off is None:
            continue
        why = meaning_failure(f.site, data, off, bool(f.patched))
        if why:
            say(f"{f.site.id}: байты совпали, но смысл не сошёлся ({why}). "
                f"Файл не изменён.")
            return False
    return True


class Found:
    """Результат поиска одной площадки в конкретном файле."""

    __slots__ = ("site", "stock", "patched", "mode")

    def __init__(self, site, stock, patched, mode):
        self.site, self.stock, self.patched, self.mode = site, stock, patched, mode

    @property
    def total(self):
        return len(self.stock) + len(self.patched)

    @property
    def offset(self):
        if len(self.stock) == 1:
            return self.stock[0]
        if len(self.patched) == 1:
            return self.patched[0]
        return None

    @property
    def state(self):
        if len(self.stock) == 1:
            return f"стоковая @0x{self.stock[0]:X}"
        if len(self.patched) == 1:
            return f"пропатчена @0x{self.patched[0]:X}"
        return f"не найдена ({len(self.stock)}/{len(self.patched)})"


# ══════════════════════════════════════════════════════════════════════════
#  Antigravity IDE — другой продукт, другая проверка
# ══════════════════════════════════════════════════════════════════════════
# CLI и IDE устроены по-разному, и путать их нельзя:
#
#   * в CLI language server ВКОМПИЛИРОВАН в agy, поэтому проверка живёт в
#     Go-функциях и патчится байтами (классы Site выше);
#   * в IDE language server скачивается отдельно при первом запуске, а
#     клиентский гейт висит в JavaScript — в `resources/app/out/main.js`.
#
# Там после `resetIsTierGCPTos(),` стоит проверка `this._<поле>.isGoogleInternal`:
# «внутренний ли это сотрудник Google». Ветка для внутренних проходит без
# проверки региона, внешняя уходит в выбор проекта и падает на eligibility.
# Патч подставляет `true` — переменная длина, поэтому это не байтовая
# площадка, а замена текста.
#
# Имена Go-функций здесь не помогут: файл не Go-бинарник, pclntab в нём нет.
# Зато площадка нашлась независимо в двух других проектах (QNIX-Dev и
# AvenCores) — то есть это реальная проверка, а не совпадение.

IDE_SIDECAR_SUFFIX = ".agpatch.ide.json"

IDE_STOCK = re.compile(
    rb"(resetIsTierGCPTos\(\),)this\.[A-Za-z_$0-9]+\.isGoogleInternal")
IDE_PATCHED = re.compile(rb"resetIsTierGCPTos\(\),true\b")

# Куда движок VS Code складывает скомпилированный байткод. Без очистки IDE
# возьмёт старый кэш и выполнит непропатченный код, хотя файл уже изменён.
IDE_CACHE_SUBDIRS = (("CachedData",), ("Code Cache", "js"))


def ide_cache_dirs():
    """Каталоги кэша JS, которые надо сбросить после правки main.js."""
    home = os.path.expanduser("~")
    if os.name == "nt":
        bases = [os.path.expandvars(p) for p in (
            r"%USERPROFILE%\scoop\persist\antigravity-ide\data\user-data",
            r"%APPDATA%\Antigravity IDE")]
    elif sys.platform == "darwin":
        bases = [os.path.join(home, "Library", "Application Support",
                              "Antigravity IDE")]
    else:
        cfg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
        bases = [os.path.join(cfg, "Antigravity IDE"),
                 os.path.join(cfg, "antigravity")]
    dirs = []
    for base in bases:
        for parts in IDE_CACHE_SUBDIRS:
            dirs.append(os.path.join(base, *parts))
    return dirs


def ide_autodetect(preferred=None):
    """Путь к main.js установленной Antigravity IDE (или None).

    Ищем по известным местам установки, а не обходом диска: полный поиск по
    домашнему каталогу занимает минуты, а IDE либо стоит в стандартном месте,
    либо её нет вовсе.
    """
    rel_dirs = (os.path.join("resources", "app", "out"),)
    cands = [preferred]
    if sys.platform == "darwin":
        apps = ["/Applications", os.path.join(os.path.expanduser("~"),
                                              "Applications")]
        for a in apps:
            cands.append(os.path.join(a, "Antigravity IDE.app",
                                      "Contents", "Resources", "app", "out",
                                      "main.js"))
    elif os.name == "nt":
        for root in (os.environ.get("LOCALAPPDATA"),
                     os.environ.get("PROGRAMFILES"),
                     os.environ.get("PROGRAMFILES(X86)")):
            if not root:
                continue
            for name in ("antigravity-ide", "antigravity", "Antigravity IDE"):
                cands.append(os.path.join(root, "Programs", name,
                                          "resources", "app", "out", "main.js"))
                cands.append(os.path.join(root, name,
                                          "resources", "app", "out", "main.js"))
    else:
        for name in ("antigravity-ide", "Antigravity IDE", "antigravity"):
            cands.append(os.path.join("/opt", name, "resources", "app", "out",
                                      "main.js"))
        cands.append(os.path.join(os.path.expanduser("~"), ".local", "share",
                                  "antigravity-ide", "resources", "app", "out",
                                  "main.js"))
    for c in filter(None, cands):
        if os.path.isfile(c):
            return c
    # запасной путь: каталоги вида /opt/*ntigravity* — установщик .deb/.rpm
    # кладёт приложение под именем, которое может отличаться от ожидаемого
    if sys.platform not in ("darwin",) and os.name != "nt":
        for parent in ("/opt", "/usr/share", "/usr/lib", "/usr/local/share"):
            try:
                names = os.listdir(parent)
            except OSError:
                continue
            for n in names:
                if "ntigravity" not in n.lower():
                    continue
                for d in rel_dirs:
                    c = os.path.join(parent, n, d, "main.js")
                    if os.path.isfile(c):
                        return c
    return None


def ide_state(data):
    """'stock', 'patched' или 'unknown' — по содержимому main.js."""
    stock = len(IDE_STOCK.findall(data))
    patched = len(IDE_PATCHED.findall(data))
    if stock and patched:
        return "ambiguous"
    if stock == 1:
        return "stock"
    if patched == 1:
        return "patched"
    return "unknown"


def ide_sidecar_path(path):
    return path + IDE_SIDECAR_SUFFIX


def ide_sidecar_read(path):
    """Запись об исходном тексте площадки; None, если её нет или она битая."""
    try:
        with open(ide_sidecar_path(path), "r", encoding="utf-8") as f:
            rec = json.load(f)
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(rec, dict):
        return None
    orig = rec.get("original")
    if not isinstance(orig, str) or not orig.startswith("resetIsTierGCPTos(),"):
        return None
    if not isinstance(rec.get("sha256_after"), str):
        return None
    return rec


def ide_sidecar_write(path, original, sha_before, sha_after):
    rec = {"kind": "ide", "original": original,
           "sha256_before": sha_before, "sha256_after": sha_after}
    write_atomic_text(ide_sidecar_path(path),
                      json.dumps(rec, ensure_ascii=False, indent=1) + "\n")


def ide_apply(path, data, say):
    """Патч IDE. Возвращает код выхода."""
    state = ide_state(data)
    if state == "patched":
        say("IDE: уже пропатчен")
        return 0
    if state == "ambiguous":
        say("IDE: в main.js одновременно стоковая и пропатченная проверка — "
            "файл изменён чем-то ещё, не трогаю", file=sys.stderr)
        return 1
    if state != "stock":
        msg = ("IDE: проверка isGoogleInternal не найдена — версия изменилась, "
               "нужна новая сигнатура (см. README). Файл не изменён.")
        say(msg, file=sys.stderr)
        return 1

    m = IDE_STOCK.search(data)
    original = data[m.start():m.end()].decode("utf-8")
    patched = IDE_STOCK.sub(rb"\1true", data, count=1)
    if len(patched) != len(data) - (len(original) - len(b"resetIsTierGCPTos(),true")):
        say("IDE: неожиданная длина результата — отмена", file=sys.stderr)
        return 1

    sha_before = sha256(data)
    write_atomic(path, patched)
    ide_sidecar_write(path, original, sha_before, sha256(patched))
    # порядок важен: сначала подписываем, потом чистим кэш — иначе IDE
    # успеет скомпилировать старый файл, пока подпись ещё не готова
    s = resign_ide_macos(path)
    cleared = ide_clear_cache(say)
    say(f"IDE: проверка isGoogleInternal → true @0x{m.start():X}")
    if s:
        say(f"IDE: {s}")
    if cleared:
        say(f"IDE: сброшено кэшей JS: {cleared}")
    say("IDE: перезапустите Antigravity IDE")
    return 0


def ide_restore(path, data, say):
    """Снять патч IDE. Возвращает код выхода."""
    state = ide_state(data)
    if state == "stock":
        say("IDE: не пропатчен — откатывать нечего")
        return 0
    if state != "patched":
        say("IDE: состояние непонятно — ни стоковой, ни патченной проверки нет",
            file=sys.stderr)
        return 1

    rec = ide_sidecar_read(path)
    if not rec:
        # Вычислить исходный текст неоткуда: имя поля isGoogleInternal
        # потеряно при замене, а угадывать его — значит записать в файл
        # нерабочий JavaScript.
        say("IDE: нет записи об исходном тексте (" +
            os.path.basename(ide_sidecar_path(path)) + ") — откат невозможен "
            "без переустановки IDE", file=sys.stderr)
        return 1
    original = rec["original"].encode("utf-8")
    restored = IDE_PATCHED.sub(lambda _m: original, data, count=1)
    if restored == data:
        say("IDE: патченная проверка не найдена — файл не изменён",
            file=sys.stderr)
        return 1
    write_atomic(path, restored)
    try:
        os.unlink(ide_sidecar_path(path))
    except OSError:
        pass
    s = resign_ide_macos(path)
    ide_clear_cache(say)
    say("IDE: патч снят")
    if s:
        say(f"IDE: {s}")
    return 0


def ide_clear_cache(say=None):
    """Удаляет кэш скомпилированного JS. Возвращает число удалённых каталогов."""
    n = 0
    for d in ide_cache_dirs():
        if not os.path.isdir(d):
            continue
        try:
            shutil.rmtree(d)
            n += 1
        except OSError as e:
            if say:
                say(f"IDE: не удалось очистить кэш {d}: {e}")
    return n


def _ide_bundle(path):
    """Путь к .app-бандлу, внутри которого лежит main.js (macOS), иначе None."""
    if sys.platform != "darwin":
        return None
    cur = os.path.abspath(path)
    while cur and cur != "/":
        if cur.endswith(".app"):
            return cur
        cur = os.path.dirname(cur)
    return None


def resign_ide_macos(path):
    """Правка main.js ломает подпись бандла — на Apple Silicon он не запустится."""
    if sys.platform != "darwin":
        return None
    bundle = _ide_bundle(path)
    if not bundle:
        return None
    # Снимаем карантин Gatekeeper (отсутствие xattr/атрибута — не ошибка).
    try:
        _spawn(["xattr", "-dr", "com.apple.quarantine", bundle], text=True)
    except (FileNotFoundError, OSError):
        pass
    try:
        r = _spawn(["codesign", "--force", "--deep", "--sign", "-", bundle],
                   text=True)
        if r.returncode != 0:
            return f"codesign: {r.stderr.strip()[:120]}"
        v = _spawn(["codesign", "--verify", bundle], text=True)
        if v.returncode != 0:
            return f"codesign --verify: {v.stderr.strip()[:120]}"
        return "бандл подписан ad-hoc и проверен"
    except FileNotFoundError:
        return "codesign не найден — подпишите бандл вручную"


def ide_status_line(path, data):
    labels = {"stock": "IDE НЕ пропатчен",
              "patched": "IDE: патч на месте",
              "ambiguous": "IDE: смешанное состояние",
              "unknown": "IDE: сигнатура не найдена (новая версия?)"}
    size = len(data) / (1024.0 * 1024.0)
    tail = _autostart_tail(path, managed_default=False)
    return f"{labels[ide_state(data)]}: {path} ({size:.0f} МБ){tail}"


# ══════════════════════════════════════════════════════════════════════════
#  Формат файла и таблица символов Go
# ══════════════════════════════════════════════════════════════════════════

# формат контейнера → машинный тип → архитектура
ELF_MACHINE = {0x3E: "x64", 0xB7: "arm64"}
PE_MACHINE = {0x8664: "x64", 0xAA64: "arm64"}
MACHO_CPUTYPE = {0x01000007: "x64", 0x0100000C: "arm64"}
# универсальный (fat) Mach-O: 0xCAFEBABE и перевёрнутый вариант
FAT_MACHO_MAGIC = (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca")


def detect_arch(data):
    """('x64'|'arm64', 'elf'|'pe'|'macho') или ValueError."""
    if data[:4] == b"\x7fELF":
        if len(data) < 20:
            raise ValueError("обрезанный ELF")
        return _resolve(struct.unpack_from("<H", data, 18)[0], ELF_MACHINE,
                        "ELF", "e_machine", "elf")
    if data[:2] == b"MZ":
        # DOS-заголовок: e_lfanew лежит по 0x3C, значит файл не короче 0x40
        if len(data) < 0x40:
            raise ValueError("обрезанный PE: файл короче DOS-заголовка")
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if pe + 24 > len(data):
            raise ValueError(f"обрезанный PE: e_lfanew=0x{pe:X} за пределами файла")
        if data[pe:pe + 4] != b"PE\0\0":
            raise ValueError("не найдена PE-подпись")
        return _resolve(struct.unpack_from("<H", data, pe + 4)[0], PE_MACHINE,
                        "PE", "machine", "pe")
    if data[:4] in FAT_MACHO_MAGIC:
        # universal-бинарь содержит несколько срезов; правка одного из них
        # оставит остальные нетронутыми, поэтому честнее отказаться
        raise ValueError(
            "универсальный (fat) Mach-O: распакуйте нужный срез через "
            "`lipo -thin arm64 -output agy agy` и патчите его")
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        if len(data) < 8:
            raise ValueError("обрезанный Mach-O: файл короче заголовка")
        return _resolve(struct.unpack_from("<I", data, 4)[0], MACHO_CPUTYPE,
                        "Mach-O", "cputype", "macho")
    raise ValueError("не ELF, не PE и не Mach-O — это не бинарник Antigravity CLI")


def _resolve(mach, table, kind, field, fmt):
    arch = table.get(mach)
    if not arch:
        raise ValueError(f"неизвестная {kind}-архитектура {field}=0x{mach:X}")
    return arch, fmt


_HASH_CHUNK = 4 * 1024 * 1024


def sha256(data):
    """sha256 по уже прочитанным байтам.

    Раньше функция принимала путь и перечитывала файл; на бинарнике 272 МБ
    это лишние ~190 мс при каждом запуске, то есть четверть всего времени.
    """
    return hashlib.sha256(data).hexdigest()


def hash_file(path, algo="sha256", chunk_size=_HASH_CHUNK):
    """Потоковый хеш файла чанками (постоянная память ~4 МБ)."""
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _file_stamp(path):
    st = os.stat(path)
    return st.st_size, getattr(st, "st_mtime_ns", int(st.st_mtime * 1000000000))


def _fast_skip_unchanged(path):
    """True, если sidecar подтверждает, что файл не менялся (size + mtime_ns)."""
    rec = read_sidecar(path)
    if not rec or rec.get("partial"):
        return False
    rec_size = rec.get("size")
    rec_mtime = rec.get("mtime_ns")
    if not isinstance(rec_size, int) or not isinstance(rec_mtime, int):
        return False
    if not rec.get("sha256_after"):
        return False
    try:
        cur_size, cur_mtime = _file_stamp(path)
    except OSError:
        return False
    return cur_size == rec_size and cur_mtime == rec_mtime


class _MappedFile:
    """Контекст чтения бинарника через mmap.ACCESS_READ (fallback для 0-байтных)."""

    def __init__(self, path):
        self.path = path
        self._fh = None
        self._mm = None

    def __enter__(self):
        self._fh = open(self.path, "rb")
        try:
            size = os.fstat(self._fh.fileno()).st_size
            if size == 0:
                return b""
            self._mm = mmap.mmap(self._fh.fileno(), 0, access=mmap.ACCESS_READ)
            try:
                self._mm.madvise(mmap.MADV_SEQUENTIAL)
            except (AttributeError, OSError, ValueError):
                pass
            return self._mm
        except BaseException:
            self.close()
            raise

    def close(self):
        if self._mm is not None:
            try:
                try:
                    self._mm.madvise(mmap.MADV_DONTNEED)
                except (AttributeError, OSError, ValueError):
                    pass
                self._mm.close()
            finally:
                self._mm = None
        if self._fh is not None:
            try:
                self._fh.close()
            finally:
                self._fh = None

    def __exit__(self, *exc):
        self.close()
        return False


def text_bounds(data):
    """(файловое смещение __text, его VA, размер) или None.

    Разбор контейнера вынесен в отдельные функции и выбирается по сигнатуре
    файла — без цепочки if в теле.
    """
    for magic, parser in _TEXT_PARSERS:
        if data[:len(magic)] == magic:
            return parser(data)
    return None


def _elf_text(data):
    # EI_CLASS: 1 = ELF32 (заголовок 52 байта, секции по 40), 2 = ELF64
    # (заголовок 64, секции по 64). EI_DATA: 1 = little-endian, 2 = big-endian.
    # Antigravity CLI собирается только под little-endian, но если пришёл
    # big-endian файл, молча прочитать его как LE — значит выдать мусорные
    # смещения; поэтому честно отказываемся.
    if len(data) < 0x40:
        return None
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2) or ei_data != 1:
        return None
    if len(data) < (0x34 if ei_class == 1 else 0x40):
        return None
    # в ELF32 e_shoff — 4-байтовое поле по 0x20, в ELF64 — 8-байтовое по 0x28;
    # читать ELF32 как ELF64 значило бы взять e_flags+e_ehsize как смещение
    if ei_class == 1:
        shoff = struct.unpack_from("<I", data, 0x20)[0]
    else:
        shoff = struct.unpack_from("<Q", data, 0x28)[0]
    # хвост ELF-заголовка тоже разной длины: в ELF32 e_shentsize/e_shnum/
    # e_shstrndx лежат по 0x2E/0x30/0x32, в ELF64 — по 0x3A/0x3C/0x3E
    tail = 0x2E if ei_class == 1 else 0x3A
    shentsize = struct.unpack_from("<H", data, tail)[0]
    shnum = struct.unpack_from("<H", data, tail + 2)[0]
    shstrndx = struct.unpack_from("<H", data, tail + 4)[0]
    # минимум 40 байт на запись в ELF32 и 64 в ELF64; проверяем, что таблица
    # целиком лежит внутри файла — иначе смещения поверят мусору
    min_size = 40 if ei_class == 1 else 64
    if shentsize < min_size or shnum == 0 or shstrndx >= shnum:
        return None
    if shoff + shnum * shentsize > len(data):
        return None
    # У записи секции в ELF32 и ELF64 разные смещения и разрядность полей:
    #            sh_addr  sh_offset  sh_size
    #   ELF32       0x0C       0x10      0x14   (по 4 байта)
    #   ELF64       0x10       0x18      0x20   (по 8 байт)
    # Формат строки таблицы секций выбираем по классу, иначе у ELF32
    # прочитались бы поля соседних записей — «правдоподобное» смещение,
    # указывающее в середину файла.
    if ei_class == 1:
        fmt, addr_off, off_off, size_off = "<I", 0x0C, 0x10, 0x14
    else:
        fmt, addr_off, off_off, size_off = "<Q", 0x10, 0x18, 0x20
    strtab = struct.unpack_from(fmt, data, shoff + shstrndx * shentsize + off_off)[0]
    if not (0 < strtab < len(data)):
        return None
    for k in range(shnum):
        o = shoff + k * shentsize
        nameoff = struct.unpack_from("<I", data, o)[0]
        end = data.find(b"\0", strtab + nameoff)
        if end < 0:
            continue
        if data[strtab + nameoff:end] == b".text":
            # fileoff, а не addr: в файле секция лежит по смещению
            off = struct.unpack_from(fmt, data, o + off_off)[0]
            size = struct.unpack_from(fmt, data, o + size_off)[0]
            if size == 0 or off + size > len(data):
                return None
            return (off, struct.unpack_from(fmt, data, o + addr_off)[0], size)
    return None


def _pe_text(data):
    if len(data) < 0x40:
        return None
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 24 > len(data) or data[pe:pe + 4] != b"PE\0\0":
        return None
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    optsz = struct.unpack_from("<H", data, pe + 20)[0]
    if nsec == 0 or nsec > 96:          # больше секций, чем бывает у Go-бинаря
        return None
    opt = pe + 24
    if opt + optsz > len(data) or optsz < 64:
        return None
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x20B:                  # PE32+
        base = struct.unpack_from("<Q", data, opt + 24)[0]
    elif magic == 0x10B:                # PE32
        base = struct.unpack_from("<I", data, opt + 28)[0]
    else:
        return None
    sec = opt + optsz
    if sec + nsec * 40 > len(data):
        return None
    for i in range(nsec):
        o = sec + i * 40
        if data[o:o + 8].rstrip(b"\0") == b".text":
            # В заголовке секции два разных размера: VirtualSize (0x08) — сколько
            # секция занимает в памяти, SizeOfRawData (0x10) — сколько байт ей
            # отведено В ФАЙЛЕ. Для чтения файла нужен второй: он может быть
            # меньше (хвост не хранится) или больше (выравнивание до FileAlignment).
            raw = struct.unpack_from("<I", data, o + 20)[0]
            size = struct.unpack_from("<I", data, o + 16)[0]
            # Нулевой SizeOfRawData значит «в файле ничего не лежит» — код
            # взять неоткуда. Обрезанный файл тоже не разбираем: иначе
            # смещения указывали бы за конец данных.
            if size == 0 or raw + size > len(data):
                return None
            return (raw, base + struct.unpack_from("<I", data, o + 12)[0], size)
    return None


def _macho_text(data):
    if len(data) < 32:
        return None
    # MH_MAGIC (0xfeedface) — 32-битный Mach-O, MH_MAGIC_64 (0xfeedfacf) —
    # 64-битный. У них разные размеры команд сегмента и записей секций,
    # поэтому разбирать 32-битный файл как 64-битный нельзя.
    is64 = data[:4] == b"\xcf\xfa\xed\xfe"
    seg_cmd, seg_head, sect_size = ((0x19, 72, 80) if is64
                                    else (0x1, 56, 68))
    ncmds = struct.unpack_from("<I", data, 16)[0]
    if ncmds == 0 or ncmds > 4096:
        return None
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(data):
            return None
        cmd = struct.unpack_from("<I", data, off)[0]
        size = struct.unpack_from("<I", data, off + 4)[0]
        if size < 8 or off + size > len(data):
            return None
        if cmd == seg_cmd:                         # LC_SEGMENT / LC_SEGMENT_64
            if size < seg_head:
                return None
            nsects = struct.unpack_from("<I", data, off + seg_head - 8)[0]
            if nsects > 512 or off + seg_head + nsects * sect_size > len(data):
                return None
            for i in range(nsects):
                o = off + seg_head + i * sect_size
                # нужна именно секция __text: у сегмента __TEXT fileoff другой
                if data[o:o + 16].rstrip(b"\0") == b"__text":
                    # sectname/segname занимают по 16 байт в обоих классах, а
                    # дальше раскладка расходится:
                    #   section     addr 0x20 (4), size 0x24 (4), offset 0x28 (4)
                    #   section_64  addr 0x20 (8), size 0x28 (8), offset 0x30 (4)
                    # Читать 32-битную запись по 64-битным смещениям значило бы
                    # взять старшую половину addr как size и чужое поле как
                    # offset — «правдоподобное» смещение в середину файла.
                    if is64:
                        addr_fmt, addr_at = "<Q", 32
                        size_fmt, size_at = "<Q", 40
                    else:
                        addr_fmt, addr_at = "<I", 32
                        size_fmt, size_at = "<I", 36
                    foff = struct.unpack_from("<I", data, o + (48 if is64 else 40))[0]
                    size2 = struct.unpack_from(size_fmt, data, o + size_at)[0]
                    if size2 == 0 or foff + size2 > len(data):
                        return None
                    return (foff,
                            struct.unpack_from(addr_fmt, data, o + addr_at)[0],
                            size2)
        off += size
    return None


# ── раскладка контейнера для поиска runtime.text ───────────────────────────
# В Go 1.20+ у старого и нового agy entryoff в functab отсчитываются от
# runtime.text, а не от начала файла-.text. В 1.6.4 firstmoduledata.text
# оказался равен Va(.text) + 0x80: первые 0x80 байт .text — не Go-код.
# Базу берём из firstmoduledata: у PIE ELF она лежит в R_*_RELATIVE
# релокациях (.rela.dyn), у не-PIE и PE/Mach-O — прямо в data-секциях.
# Не нашли — возвращаем None и живём по-старому (от начала .text).

def _foff_to_va(segs, foff):
    for va, off, size in segs:
        if off <= foff < off + size:
            return va + (foff - off)
    return None


def _va_to_foff(segs, va):
    for start, off, size in segs:
        if start <= va < start + size:
            return off + (va - start)
    return None


def _elf_section_data(data):
    """[(va, foff, size)] секций ELF64 LE (NOBITS пропускаем)."""
    if len(data) < 0x40 or data[:4] != b"\x7fELF":
        return None
    if data[4] != 2 or data[5] != 1:
        return None
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    shnum = struct.unpack_from("<H", data, 0x3C)[0]
    if shoff == 0 or shnum == 0 or shentsize < 64:
        return None
    if shoff + shnum * shentsize > len(data):
        return None
    segs, rela, wdata = [], [], []
    for k in range(shnum):
        o = shoff + k * shentsize
        stype, flags = struct.unpack_from("<II", data, o + 4)
        addr, off, size = struct.unpack_from("<QQQ", data, o + 0x10)
        if size == 0 or stype == 8:        # SHT_NOBITS — байтов в файле нет
            continue
        if off + size > len(data):
            continue
        if addr:
            segs.append((addr, off, size))
        if stype == 4 and size % 24 == 0:  # SHT_RELA, записи по 24 байта
            rela.append((off, size))
        if stype == 1 and (flags & 1):     # SHT_PROGBITS | SHF_WRITE
            wdata.append((off, size))
    return segs, rela, wdata


def _elf_phdr_data(data):
    """[(va, foff, size)] из PT_LOAD (для ELF без таблицы секций)."""
    if len(data) < 0x40 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None
    phoff = struct.unpack_from("<Q", data, 0x20)[0]
    phentsize = struct.unpack_from("<H", data, 0x36)[0]
    phnum = struct.unpack_from("<H", data, 0x38)[0]
    if phoff == 0 or phnum == 0 or phentsize < 56:
        return None
    if phoff + phnum * phentsize > len(data):
        return None
    segs = []
    for k in range(phnum):
        o = phoff + k * phentsize
        if struct.unpack_from("<I", data, o)[0] == 1:  # PT_LOAD
            off, va, _p, filesz = struct.unpack_from("<QQQQ", data, o + 8)
            if filesz:
                segs.append((va, off, filesz))
    return segs or None


def _pe_section_data(data):
    """(segs, data) для PE: сегменты по секциям, data — не-exec секции."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 24 > len(data) or data[pe:pe + 4] != b"PE\0\0":
        return None
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    optsz = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    if opt + optsz > len(data) or optsz < 64:
        return None
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x20B:
        base = struct.unpack_from("<Q", data, opt + 24)[0]
    elif magic == 0x10B:
        base = struct.unpack_from("<I", data, opt + 28)[0]
    else:
        return None
    sec = opt + optsz
    if sec + nsec * 40 > len(data):
        return None
    segs, dsec = [], []
    for i in range(nsec):
        o = sec + i * 40
        vsize, vaddr, raw, rawptr = struct.unpack_from("<IIII", data, o + 8)
        chars = struct.unpack_from("<I", data, o + 36)[0]
        rawsize = raw
        if rawsize == 0 or rawptr + rawsize > len(data):
            continue
        segs.append((base + vaddr, rawptr, rawsize))
        if not (chars & 0x20000000):       # IMAGE_SCN_MEM_EXECUTE
            dsec.append((rawptr, rawsize))
    return segs, [], dsec


def _macho_section_data(data):
    """(segs, data) для Mach-O 64."""
    if len(data) < 32 or data[:4] != b"\xcf\xfa\xed\xfe":
        return None
    ncmds = struct.unpack_from("<I", data, 16)[0]
    if ncmds == 0 or ncmds > 4096:
        return None
    off = 32
    segs, dsec = [], []
    for _ in range(ncmds):
        if off + 8 > len(data):
            return None
        cmd, size = struct.unpack_from("<II", data, off)
        if size < 8 or off + size > len(data):
            return None
        if cmd == 0x19:                    # LC_SEGMENT_64
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, off + 24)
            initprot = struct.unpack_from("<I", data, off + 60)[0]
            if filesize:
                segs.append((vmaddr, fileoff, filesize))
                if initprot & 2:           # VM_PROT_WRITE
                    dsec.append((fileoff, filesize))
        off += size
    return (segs, [], dsec) if segs else None


def _container_layout(data):
    """(segs, rela, data-области) для поиска firstmoduledata."""
    if data[:4] == b"\x7fELF":
        lay = _elf_section_data(data)
        if lay is None:
            ph = _elf_phdr_data(data)
            return (ph, [], ph) if ph else None
        return lay
    if data[:2] == b"MZ":
        return _pe_section_data(data)
    if data[:4] == b"\xcf\xfa\xed\xfe":
        return _macho_section_data(data)
    return None


def _text_base(data, pcln_foff, fn_off, pcln_off, code_bounds=None):
    """Файловое смещение runtime.text (entryoff=0) или None.

    Смотрим firstmoduledata: в PIE ELF его поля задаются R_*_RELATIVE
    релокациями в .rela.dyn (+0x00 pcHeader, +0x08 funcname, +0x68 pcln,
    +0xb0 text); в не-PIE и PE/Mach-O значения лежат прямо в data.

    Смещения +0x00/+0x08/+0x68/+0xb0 — это раскладка moduledata, а не наша
    выдумка: она задана компилятором. Но полагаться на неё одну нельзя —
    порядок полей может измениться, и тогда патчер молча потеряет символы.
    Поэтому поле text сначала ищется по адресу +0xb0, а если его там нет,
    берётся любое поле окна, чей адрес попадает в секцию кода: код ищется по
    содержимому, а не по номеру поля.
    """
    lay = _container_layout(data)
    if not lay:
        return None
    segs, relas, datas = lay
    lo, hi = code_bounds if code_bounds else (0, len(data))

    def code_foff(va):
        """VA -> файловое смещение, только если адрес внутри секции кода."""
        f = _va_to_foff(segs, va)
        return f if f is not None and lo <= f < hi else None

    pcln_va = _foff_to_va(segs, pcln_foff)
    if pcln_va is None:
        # ET_REL и неполные таблицы секций: адрес совпадает со смещением
        pcln_va = pcln_foff
    exp_fn = pcln_va + fn_off
    exp_pcln = pcln_va + pcln_off
    needle = struct.pack("<Q", pcln_va)
    for off, size in datas:
        end = off + size
        pos = off
        while True:
            hit = data.find(needle, pos, end)
            if hit < 0:
                break
            if hit + 192 <= end:
                vals = struct.unpack_from("<24Q", data, hit)
                if vals[1] == exp_fn and vals[13] == exp_pcln:
                    base = code_foff(vals[22])
                    if base is not None:
                        return base
                    # раскладка уехала: ищем поле с адресом в секции кода
                    best = None
                    for k in range(16, 24):
                        f = code_foff(vals[k])
                        if f is not None and (best is None or f < best):
                            best = f
                    if best is not None:
                        return best
            pos = hit + 8
    for off, size in relas:
        end = off + size
        pos = off
        while True:
            hit = data.find(needle, pos, end)
            if hit < 0:
                break
            pos = hit + 1
            if (hit - off) % 24 != 16:     # поле r_addend
                continue
            ep = hit - 16
            if ep + 24 > end:
                continue
            base_ro = struct.unpack_from("<Q", data, ep)[0]
            fn_ok = False
            text_va = None
            fallback = None
            for k in range(1, 24):
                p2 = ep + k * 24
                if p2 + 24 > end:
                    break
                ro2, _info2, add2 = struct.unpack_from("<QQq", data, p2)
                delta = ro2 - base_ro
                if delta == 8 and add2 == exp_fn:
                    fn_ok = True
                elif delta == 176:
                    text_va = add2
                elif delta > 184:
                    break
                if delta in (168, 176, 184) and add2 > 0:
                    # 0xa8/0xb0/0xb8 — minpc/maxpc/text/etext в разных
                    # раскладках; берём то, что реально попало в код
                    f = code_foff(add2)
                    if f is not None and (fallback is None or f < fallback):
                        fallback = f
            if fn_ok:
                if text_va is not None and text_va > 0:
                    base = code_foff(text_va)
                    if base is not None:
                        return base
                if fallback is not None:
                    return fallback
    return None


# сигнатура файла → разборщик секции с кодом
_TEXT_PARSERS = (
    (b"\x7fELF", _elf_text),
    (b"MZ", _pe_text),
    (b"\xcf\xfa\xed\xfe", _macho_text),
    (b"\xce\xfa\xed\xfe", _macho_text),
)

PCLNTAB_MAGIC = re.compile(rb"\xf1\xff\xff\xff\x00\x00[\x01\x02\x04]\x08")


class GoSymbols:
    """Разбор pclntab: файловое смещение → имя Go-функции.

    Имена функций в pclntab не меняются при обычных релизах, в отличие от
    байтов инструкций, поэтому площадки ищутся по ним.
    """

    def __init__(self, data):
        self.d = data
        self.ok = False
        # Значения по умолчанию обязательны: если таблица отвергнута, ok
        # остаётся False, но name() и body() всё равно должны отвечать пусто,
        # а не падать с AttributeError на отсутствующем поле.
        self.nfunc = 0
        self.functab = 0
        self.namebase = 0
        self.foff = 0
        self.text_size = 0
        self.base = 0
        self.hdr_base = None    # база из pcHeader.textStart
        self.md_base = None     # база из firstmoduledata
        self.names_ok = False   # выборка имён действительно разрешилась
        bounds = text_bounds(data)
        if not bounds:
            return
        # bounds = (файловое смещение .text, его VA, размер);
        # text_size нужен, чтобы найти конец тела ПОСЛЕДНЕЙ функции
        self.foff, self.text_size = bounds[0], bounds[2]
        self.base = self.foff
        # pclntab никогда не лежит внутри исполняемого кода (.text): пропуск
        # диапазона [foff, foff + text_size) экономит чтение ~100 МБ страниц.
        # Поиск префикса через bytes/mmap.find() идёт в C (memmem) быстрее regex.
        pcln_prefix = b"\xf1\xff\xff\xff\x00\x00"
        ranges = ((0, self.foff), (self.foff + self.text_size, len(data)))

        def _matches():
            for r0, r1 in ranges:
                if r1 <= r0:
                    continue
                pos = r0
                while True:
                    hit = data.find(pcln_prefix, pos, r1)
                    if hit < 0:
                        break
                    pos = hit + 1
                    if hit + 8 <= len(data) and data[hit + 6] in (1, 2, 4) and data[hit + 7] == 8:
                        yield hit

        for m in _matches():
            try:
                nfunc = struct.unpack_from("<Q", data, m + 8)[0]
                fn_off = struct.unpack_from("<Q", data, m + 32)[0]
                pc_off = struct.unpack_from("<Q", data, m + 64)[0]
            except struct.error:
                continue
            if not (1000 < nfunc < 2_000_000):
                continue
            if not (0 < pc_off < len(data) - m and 0 < fn_off < len(data) - m):
                continue
            # порядок блоков pcHeader фиксирован: funcname идёт раньше pcln.
            # Перепутанные поля дают правдоподобные на вид смещения, поэтому
            # проверяем и это, а не только попадание внутрь файла
            if not (0 < fn_off < pc_off):
                continue
            # textStart — база, от которой отсчитываются entryoff в functab.
            # В проверенных сборках (ELF/PE/Mach-O, x64/ARM64) линкер пишет
            # туда ноль, и тогда базу задаёт firstmoduledata. Но это свойство
            # конкретных сборок, а не закона: если там окажется настоящий
            # адрес, поле надо ИСПОЛЬЗОВАТЬ, а не отбрасывать кандидата —
            # иначе патчер молча теряет поиск по символам. Ненулевое значение
            # принимаем только когда адрес действительно попадает в код:
            # таблица, ссылающаяся в никуда, отвергается, как и раньше.
            text_start = struct.unpack_from("<Q", data, m + 24)[0]
            if text_start != 0:
                segs = (_container_layout(data) or ([], [], []))[0]
                hdr_base = _va_to_foff(segs, text_start) if segs else None
                # база из заголовка обязана не только попасть в секцию кода,
                # но и быть согласованной с таблицей: base + последний entryoff
                # не должен вылезти за конец секции. Без этой сверки неверный,
                # но «правдоподобный» textStart сдвинул бы все тела функций.
                last_entry = struct.unpack_from(
                    "<I", data, m + pc_off + (nfunc - 1) * 8)[0]
                if hdr_base is None or not (
                        self.foff <= hdr_base < self.foff + max(self.text_size, 1)) \
                        or hdr_base + last_entry > self.foff + self.text_size:
                    hdr_base = None
            else:
                hdr_base = None
            # ptrSize=8 и minLC=1 (x86) или 4 (ARM64)
            ptr_size, min_lc = data[m + 7], data[m + 6]
            if ptr_size != 8 or min_lc not in (1, 4):
                continue
            functab = m + pc_off
            if functab + nfunc * 8 > len(data):
                continue
            # таблица обязана быть монотонной: по ней сопоставляются границы
            # функций с файловыми смещениями, и «перепутанный» порядок отдал бы
            # чужое тело. Проверяем ВСЮ таблицу — это ~27 мс на 200 тысяч
            # записей, тогда как чтение файла занимает сотни миллисекунд
            if not self._is_sorted(functab, nfunc):
                continue
            # магия и четыре поля ещё не доказывают, что таблица настоящая.
            # Дополнительно требуем, чтобы у всех проверенных записей имя
            # разрешалось: у настоящего pclntab funcoff указывает внутрь
            # блока _func, а не куда попало. Берём выборку по краям и в
            # середине — полный проход стоил бы ещё ~150 мс.
            if not self._names_resolve(functab, nfunc, m + fn_off):
                continue
            self.nfunc = nfunc
            self.functab = functab
            self.namebase = m + fn_off
            # Оба источника базы запоминаем: совпадение двух независимых
            # вычислений — доказательство, которого одно поле не даёт.
            # self-test сверяет их между собой и падает при расхождении.
            self.hdr_base = hdr_base
            self.md_base = _text_base(
                data, m, fn_off, pc_off,
                (self.foff, self.foff + max(self.text_size, 1)))
            if hdr_base is not None:
                # заголовок знает базу сам — firstmoduledata не нужен
                self.base = hdr_base
            elif self.md_base is not None and self.foff <= self.md_base \
                    < self.foff + max(self.text_size, 1):
                self.base = self.md_base
            self.names_ok = True
            self.ok = True
            return

    def _names_resolve(self, functab, nfunc, namebase, probes=17):
        """Проверка, что записи functab действительно указывают на имена.

        Настоящий pclntab даёт непустые имена для любой записи. У поддельной
        или испорченной таблицы funcoff уводит в произвольное место файла и
        имя либо пустое, либо мусорное. Проверяем несколько точек, а не одну:
        единственная запись может случайно разрешиться.
        """
        step = max(1, nfunc // probes)
        for i in range(0, nfunc, step):
            funcoff = struct.unpack_from("<I", self.d, functab + i * 8 + 4)[0]
            if not (0 < funcoff < len(self.d) - namebase):
                return False
            try:
                nameoff = struct.unpack_from("<i", self.d, functab + funcoff + 4)[0]
            except struct.error:
                return False
            start = namebase + nameoff
            if not (0 <= start < len(self.d)):
                return False
            end = self.d.find(b"\0", start)
            if end < 0 or end == start:
                return False
        return True

    def _is_sorted(self, functab, nfunc):
        """Таблица функций строго отсортирована по смещению.

        Читаем одним срезом и распаковываем разом: по одной записи то же
        самое заняло бы втрое дольше."""
        # запись functab — 8 байт: entryoff (u32) + funcoff (u32), то есть
        # ровно 2 uint32. Значит таблица целиком — nfunc * 2 uint32, а нужные
        # нам entryoff лежат по чётным индексам.
        try:
            raw = struct.unpack_from(f"<{nfunc * 2}I", self.d, functab)
        except struct.error:
            return False
        prev = -1
        # entryoff отсчитывается от начала .text, поэтому каждая запись обязана
        # попадать внутрь секции кода: значение за её концом означает, что
        # таблица не та (или nfunc завышен и чтение вышло за её пределы)
        limit = self.text_size or len(self.d)
        for k in range(0, nfunc * 2, 2):       # только поля entryoff
            cur = raw[k]
            if cur < prev or cur >= limit:
                return False
            prev = cur
        return True

    def _entry(self, i):
        return struct.unpack_from("<I", self.d, self.functab + i * 8)[0]

    def bodies_outside_text(self):
        """Сколько тел функций начинается вне .text при выбранной базе.

        Это проверка самой базы, а не таблицы: если база съехала, ВСЕ тела
        сдвигаются на одно и то же расстояние, и часть из них выходит за
        секцию кода. Считать дёшево — один проход по уже загруженным полям.
        """
        if not self.ok or not self.nfunc:
            return 0
        end = self.foff + max(self.text_size, 1)
        bad = 0
        for i in range(self.nfunc):
            start = self.base + self._entry(i)
            if not (self.foff <= start < end):
                bad += 1
        return bad

    def name(self, i):
        """Имя функции номер i ("" если запись битая).

        Все три смещения берутся из файла, поэтому каждое проверяется: битый
        или намеренно испорченный pclntab не должен приводить ни к трейсбеку,
        ни к чтению за границей данных (в Python срез не падает, но молча
        отдаёт пустую строку или мусор, и площадка «не находится» без причины).
        """
        if not (0 <= i < self.nfunc):
            return ""
        d = self.d
        try:
            funcoff = struct.unpack_from("<I", d, self.functab + i * 8 + 4)[0]
        except struct.error:
            return ""
        # funcoff — смещение записи _func от начала pclntab (namebase)
        if not (0 < funcoff < len(d) - self.namebase):
            return ""
        # nameoff лежит в записи _func, которая адресуется от functab,
        # а само имя — от namebase. Перепутать эти базы легко: получится
        # пустая строка без всякой ошибки.
        try:
            nameoff = struct.unpack_from("<i", d, self.functab + funcoff + 4)[0]
        except struct.error:
            return ""
        start = self.namebase + nameoff
        if not (0 <= start < len(d)):
            return ""
        end = d.find(b"\0", start)
        if end < 0 or end - start > 4096:      # имя функции не бывает длиннее
            return ""
        return d[start:end].decode("utf-8", "replace")

    def body(self, i):
        """(файловое смещение, длина) тела функции номер i.

        Для последней функции следующей границы нет, поэтому длина берётся до
        конца секции кода, а не «до +64 КБ»: площадка могла бы оказаться за
        этой границей и поиск по символам молча её бы пропустил.
        """
        if not (0 <= i < self.nfunc):
            return 0, 0
        # entryoff отсчитывается от начала .text, поэтому переводим обе
        # границы в файловые смещения сразу — иначе легко сложить смещение
        # с размером и получить правдоподобную, но неверную длину
        begin = self.base + self._entry(i)
        if i + 1 < self.nfunc:
            end = self.base + self._entry(i + 1)
        else:
            end = self.foff + self.text_size     # конец секции кода
        if end <= begin:
            return begin, 0
        # не выпускаем тело за пределы файла
        return begin, min(end - begin, len(self.d) - begin)

    def families(self, pattern):
        """Номера функций, чьё имя подходит под pattern."""
        out = []
        for i in range(self.nfunc):
            try:
                if pattern.search(self.name(i)):
                    out.append(i)
            except (struct.error, ValueError):
                continue
        return out


# ══════════════════════════════════════════════════════════════════════════
#  Файловые операции
# ══════════════════════════════════════════════════════════════════════════

def sidecar_path(path):
    return path + SIDECAR_SUFFIX


_TMP_SEQ = itertools.count()


def hexsp(b):
    """Байты через пробел, как `bytes.hex(' ')`, но без требования Python 3.8.

    `bytes.hex(sep)` появился только в 3.8, а патчер обещает работать на 3.6+:
    без этой замены сам патч (не --check) падал с TypeError.
    """
    return " ".join("%02x" % x for x in b)


def _spawn(cmd, text=False, timeout=None):
    """subprocess.run с захватом вывода, совместимый с Python 3.6.

    Параметр `capture_output` появился только в 3.7, поэтому везде ниже
    передаём stdout/stderr явно.
    """
    kw = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE}
    if text:
        kw.update(universal_newlines=True, encoding="utf-8", errors="replace")
    if timeout is not None:
        kw["timeout"] = timeout
    return subprocess.run(cmd, **kw)


def _temp_beside(path):
    """Уникальное имя рядом с файлом: один каталог — значит rename атомарен.

    Фиксированное имя (.agpatch.tmp) ломается, если автопатч сработал по
    таймеру и по path-юниту одновременно: второй процесс либо пишет поверх
    первого, либо получает обрезанный файл уже после rename."""
    pid = os.getpid()
    seq = next(_TMP_SEQ)
    return f"{path}.agpatch.{pid}.{seq}.tmp"


class FileLock:
    """Эксклюзивная блокировка рядом с бинарником.

    Уникальные имена временных файлов спасают только от конфликта имён. Они не
    спасают от такой последовательности: два процесса читают ОДИН исходный
    файл, затем оба пишут свой результат — второй затирает первый, и sidecar
    описывает уже не то, что лежит на диске. Такое реально случается, когда
    автопатч срабатывает по таймеру и по path-юниту одновременно.

    Блокировка берётся до чтения файла и держится до конца записи, иначе между
    «прочитал и решил» и «записал» остаётся то же окно гонки.
    """

    def __init__(self, path, timeout=30.0):
        self.path = path + ".agpatch.lock"
        self.timeout = timeout
        self.fh = None

    def __enter__(self):
        self.fh = open(self.path, "a+b")
        deadline = time.monotonic() + self.timeout
        while True:
            if self._try_lock():
                return self
            if time.monotonic() >= deadline:
                self.fh.close()
                self.fh = None
                raise SystemExit(f"не дождался блокировки {self.path}")
            time.sleep(0.05)

    def _try_lock(self):
        """Взять блокировку без ожидания; True — взяли.

        На Unix это flock, на Windows — msvcrt.locking. Одна только Unix-ветка
        оставляла Windows без блокировки вообще, а там автозапуск ставит ДВЕ
        задачи Планировщика (при входе и ежечасно), и они могут совпасть.
        """
        try:
            import fcntl
        except ImportError:
            import msvcrt
            try:
                msvcrt.locking(self.fh.fileno(), msvcrt.LK_NBLCK, 1)
                return True
            except OSError:
                return False
        try:
            fcntl.flock(self.fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            return False

    def __exit__(self, *exc):
        if self.fh:
            try:
                try:
                    import fcntl
                    fcntl.flock(self.fh.fileno(), fcntl.LOCK_UN)
                except ImportError:
                    import msvcrt
                    self.fh.seek(0)
                    msvcrt.locking(self.fh.fileno(), msvcrt.LK_UNLCK, 1)
            finally:
                self.fh.close()
                self.fh = None
        return False


def _stop_windows_process(path):
    """На Windows завершает процесс, запущенный из `path`, чтобы снять блокировку файла."""
    if os.name != "nt":
        return False
    target = os.path.realpath(path)
    ps = (
        "$t = $env:AGPATCH_TARGET; "
        "$p = Get-CimInstance Win32_Process | Where-Object { "
        "$_.ExecutablePath -and ($_.ExecutablePath -ieq $t) }; "
        "if ($p) { $p | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }; exit 0 } "
        "exit 1"
    )
    env = dict(os.environ, AGPATCH_TARGET=target)
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, timeout=10,
        )
        if r.returncode == 0:
            time.sleep(0.3)
            return True
    except (OSError, subprocess.SubprocessError):
        pass
    return False


def write_atomic(path, buf):
    tmp = _temp_beside(path)
    try:
        with open(tmp, "wb") as f:
            f.write(buf)
            f.flush()
            os.fsync(f.fileno())
        shutil.copystat(path, tmp)
        try:
            os.replace(tmp, path)
        except PermissionError:
            if os.name == "nt" and _stop_windows_process(path):
                os.replace(tmp, path)
            else:
                raise
    except PermissionError as e:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        if os.name == "nt":
            raise PermissionError(
                f"файл {path} занят запущенным процессом — "
                f"закройте Antigravity / agy и повторите") from e
        raise
    except BaseException:
        # не оставляем мусор в каталоге с бинарником
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def resign_macos(path):
    """Патч ломает подпись; на Apple Silicon неподписанный бинарь не запустится."""
    if sys.platform != "darwin":
        return None
    try:
        r = _spawn(["codesign", "--force", "--sign", "-", path], text=True)
        if r.returncode != 0:
            return f"codesign: {r.stderr.strip()[:120]}"
        v = _spawn(["codesign", "--verify", path], text=True)
        if v.returncode != 0:
            return f"codesign --verify: {v.stderr.strip()[:120]}"
        return "подписан ad-hoc и проверен"
    except FileNotFoundError:
        return "codesign не найден — подпишите вручную"


def autodetect_all(preferred=None):
    """Ищет все бинарники agy там, куда их ставит официальный установщик.

    Возвращает список уникальных (по realpath) существующих и читаемых путей
    в порядке приоритета. Если ничего не найдено — завершается с ошибкой.
    """
    name = "agy.exe" if os.name == "nt" else "agy"
    home = os.path.expanduser("~")
    cands = [preferred, shutil.which(name)]
    if os.name == "nt":
        for root in (os.environ.get("LOCALAPPDATA"), os.environ.get("PROGRAMFILES"),
                     os.environ.get("PROGRAMFILES(X86)")):
            if root:
                cands += [os.path.join(root, "Programs", "antigravity-cli", name),
                          os.path.join(root, "antigravity-cli", name),
                          os.path.join(root, "Programs", "antigravity", name)]
    else:
        cands += [os.path.join(d, name) for d in (
            os.path.join(home, ".local", "bin"), os.path.join(home, "bin"),
            "/usr/local/bin", "/opt/homebrew/bin", "/usr/bin")]
    cands.append(os.path.join(home, ".gemini", "bin", name))

    found = []
    seen = set()
    for c in filter(None, cands):
        if os.path.isfile(c) and os.access(c, os.R_OK):
            real = os.path.realpath(c)
            if real not in seen:
                seen.add(real)
                found.append(c)
    if not found:
        sys.exit("не нашёл бинарник agy — укажите путь аргументом")
    return found


def autodetect(preferred=None):
    """Ищет основной бинарник agy (первый из найденных в системе)."""
    return autodetect_all(preferred)[0]


def _is_native_binary(path):
    """True, если файл похож на ELF, PE или Mach-O (не скрипт и не JSON)."""
    try:
        with open(path, "rb") as f:
            head = f.read(4)
    except OSError:
        return False
    return (head.startswith(b"\x7fELF") or head.startswith(b"MZ") or
            head in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                     b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
                     b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"))


def ls_autodetect(preferred=None):
    """Ищет все бинарники language_server (VS Code extension, Cursor, IDE).

    Возвращает список уникальных (по realpath) нативных бинарников.
    """
    home = os.path.expanduser("~")
    patterns = []
    if preferred:
        patterns.append(preferred)

    ext_roots = [
        os.path.join(home, ".vscode", "extensions"),
        os.path.join(home, ".vscode-oss", "extensions"),
        os.path.join(home, ".vscode-insiders", "extensions"),
        os.path.join(home, ".cursor", "extensions"),
        os.path.join(home, ".windsurf", "extensions"),
        os.path.join(home, ".antigravity", "extensions"),
    ]
    for root in ext_roots:
        patterns.append(os.path.join(root, "google.google-antigravity-*", "**", "language_server*"))
        patterns.append(os.path.join(root, "antigravity*", "**", "language_server*"))

    ide_main = ide_autodetect()
    if ide_main:
        # resources/app/out/main.js -> resources/app/extensions/antigravity*/**/language_server*
        app_dir = os.path.dirname(os.path.dirname(ide_main))
        patterns.append(os.path.join(app_dir, "extensions", "antigravity*", "**", "language_server*"))

    patterns += [
        os.path.join(home, ".gemini", "bin", "language_server*"),
        os.path.join(home, ".gemini", "antigravity", "**", "language_server*"),
        os.path.join(home, ".gemini", "antigravity-cli", "bin", "language_server*"),
    ]

    found = []
    seen = set()
    for pat in patterns:
        # recursive=True поддерживается с Python 3.5+
        for c in sorted(glob.glob(pat, recursive=True)):
            if not os.path.isfile(c) or not os.access(c, os.R_OK):
                continue
            if c.endswith(".json") or c.endswith(".agpatch"):
                continue
            if not _is_native_binary(c):
                continue
            real = os.path.realpath(c)
            if real not in seen:
                seen.add(real)
                found.append(c)
    return found


# ══════════════════════════════════════════════════════════════════════════
#  Сценарии
# ══════════════════════════════════════════════════════════════════════════

def scan(data, arch, syms):
    """[Found] — по одной записи на площадку этой архитектуры."""
    out = []
    for site in SITES[arch]:
        found = Found(site, *site.locate(data, syms))
        # Необязательные площадки (unified-вход) есть только в новых версиях.
        # Отсутствие в старой версии — норма, а не «сигнатура не найдена».
        if site.optional and found.total == 0:
            continue
        out.append(found)
    return out


def _sync_version_json(path, data_bytes, say):
    """Обновляет sha512 в agy.version.json рядом с бинарником, если он есть."""
    base = os.path.basename(path)
    stem = base[:-4] if base.lower().endswith(".exe") else base
    ver_path = os.path.join(os.path.dirname(path), f"{stem}.version.json")
    if not os.path.isfile(ver_path):
        return
    try:
        with open(ver_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
    except (OSError, ValueError):
        return
    if not isinstance(meta, dict) or "sha512" not in meta:
        return
    new_sha512 = hashlib.sha512(data_bytes).hexdigest()
    if meta.get("sha512") == new_sha512:
        return
    meta["sha512"] = new_sha512
    if "size" in meta:
        meta["size"] = len(data_bytes)
    try:
        write_atomic_text(ver_path, json.dumps(meta, indent=2))
        say(f"обновлён {os.path.basename(ver_path)}")
    except OSError:
        pass


def write_atomic_patched(path, patches, close_cb=None):
    """Копирует path во временный файл чанками, точечно пишет patches и подменяет."""
    tmp = _temp_beside(path)
    try:
        with open(path, "rb") as src, open(tmp, "wb") as dst:
            shutil.copyfileobj(src, dst, _HASH_CHUNK)
            for off, new_bytes in patches:
                dst.seek(off)
                dst.write(new_bytes)
            dst.flush()
            os.fsync(dst.fileno())
        shutil.copystat(path, tmp)
        if close_cb is not None:
            close_cb()
        try:
            os.replace(tmp, path)
        except PermissionError:
            if os.name == "nt" and _stop_windows_process(path):
                os.replace(tmp, path)
            else:
                raise
    except PermissionError as e:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        if os.name == "nt":
            raise PermissionError(
                f"файл {path} занят запущенным процессом — "
                f"закройте Antigravity / agy и повторите") from e
        raise
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _sync_version_json_file(path, say):
    """Потоково обновляет sha512 и size в agy.version.json рядом с бинарником."""
    base = os.path.basename(path)
    stem = base[:-4] if base.lower().endswith(".exe") else base
    ver_path = os.path.join(os.path.dirname(path), f"{stem}.version.json")
    if not os.path.isfile(ver_path):
        return
    try:
        with open(ver_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
    except (OSError, ValueError):
        return
    if not isinstance(meta, dict) or "sha512" not in meta:
        return
    new_sha512 = hash_file(path, "sha512")
    if meta.get("sha512") == new_sha512:
        return
    meta["sha512"] = new_sha512
    if "size" in meta:
        meta["size"] = os.path.getsize(path)
    try:
        write_atomic_text(ver_path, json.dumps(meta, indent=2))
        say(f"обновлён {os.path.basename(ver_path)}")
    except OSError:
        pass


def write_sidecar(path, record):
    write_atomic_text(sidecar_path(path), json.dumps(record, indent=1))


def write_atomic_text(path, text):
    tmp = _temp_beside(path)
    try:
        with open(tmp, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_sidecar(path):
    """Прочитать sidecar, отбросив тот, который не выдерживает проверок.

    Sidecar — это обычный JSON рядом с файлом: его может испортить прерванная
    запись, ручная правка или чужой скрипт. А применяется он к исполняемому
    файлу, поэтому мусор отсюда не должен доходить до записи байтов.
    """
    try:
        with open(sidecar_path(path)) as f:
            record = json.load(f)
    except (OSError, ValueError):
        return None
    problem = _sidecar_problem(record)
    if problem:
        print(f"sidecar отвергнут: {problem}", file=sys.stderr)
        return None
    # pending не отбрасываем: там лежат исходные байты, без которых на ARM64
    # откат невозможен. Доверие проверяется в sidecar_matches по байтам.
    return record


HEX_MAX = 64          # площадка не бывает длиннее 64 байт ни на одной платформе


def _sidecar_problem(record):
    """Почему sidecar нельзя применять (None — можно)."""
    if not isinstance(record, dict):
        return "не словарь"
    sites = record.get("sites")
    if not isinstance(sites, list):
        return "sites не список"
    seen = set()
    for e in sites:
        if not isinstance(e, dict):
            return "запись не словарь"
        sid, off = e.get("id"), e.get("offset")
        if not isinstance(sid, str) or not isinstance(off, int) or isinstance(off, bool):
            return "id/offset неверного типа"
        if off < 0:
            return f"{sid}: отрицательное смещение"
        if off in seen:
            # две записи на одно смещение: вторая перезапишет первую, и
            # восстановленный файл не совпадёт ни с одной из версий
            return f"{sid}: смещение 0x{off:X} повторяется"
        seen.add(off)
        try:
            orig = bytes.fromhex(e.get("original", ""))
            pat = bytes.fromhex(e.get("patched", ""))
        except (TypeError, ValueError):
            return f"{sid}: байты не в hex"
        if not pat or len(orig) != len(pat):
            # разная длина — запись за ожидаемые границы участка при откате
            return f"{sid}: длины original ({len(orig)}) и patched ({len(pat)}) не совпадают"
        if len(pat) > HEX_MAX:
            return f"{sid}: площадка длиннее {HEX_MAX} байт"
    return None


def _carry_over_sites(path, data, arch, found, say):
    """Записи старого sidecar о площадках, которые уже пропатчены и не в todo.

    Нужны, чтобы повторный запуск не терял исходные байты уже пропатченных
    площадок. На ARM64 `tbz`-дисплейсмент не восстанавливается вычислением,
    поэтому потеря такой записи означает, что площадку больше нельзя снять.
    """
    prev = read_sidecar(path)
    if not prev or prev.get("arch") != arch:
        return []
    # Сверять sha256_after здесь нельзя: файл как раз в промежуточном
    # состоянии, из-за которого helper и нужен. Вместо этого проверяем
    # каждую запись по её собственным байтам: если по указанному смещению
    # лежит записанный патч, площадка действительно ещё пропатчена. Если
    # файл заменили целиком (обновление agy), байты не совпадут и запись
    # будет отброшена — чужие смещения в новый sidecar не попадут.
    pending = {f.site.id for f in found if f.stock}
    out = []
    for e in prev.get("sites", []):
        if e["id"] in pending:
            continue
        patched = bytes.fromhex(e["patched"])
        off = e["offset"]
        if bytes(data[off:off + len(patched)]) == patched:
            out.append(e)
    return out


def apply_patch(path, data, arch, found, say, check_only, close_cb=None):
    todo = [(f.site, f.offset) for f in found if f.stock]
    if not todo:
        say("уже пропатчено: " + ", ".join(
            f"{f.site.id} @0x{f.offset:X}" for f in found if f.patched))
        return 0
    # Последний рубеж перед записью: место должно быть понято, а не только
    # совпасть по байтам. Проверка повторяется здесь нарочно — apply_patch
    # вызывают и напрямую (тесты, скрипты), минуя отчёт.
    if not sites_meaning_gate(data, [f for f in found if f.stock], say):
        return 1

    sha_before = hash_file(path) if isinstance(data, mmap.mmap) else hashlib.sha256(data).hexdigest()
    record = {"version": 4, "arch": arch,
              "format": detect_arch(data)[1],
              "sha256_before": sha_before, "sites": []}
    # Если часть площадок уже пропатчена (например, прошлый запуск успел
    # сделать только половину), их исходные байты лежат в старом sidecar.
    # Без переноса этих записей они пропадут, а на ARM64 откат по одним лишь
    # патченым байтам невозможен — площадка осталась бы пропатченной навсегда.
    # ВНИМАНИЕ: актуальный отчёт делает вызов report(); здесь отдельная
    # переменная, чтобы не затереть sidecar, который читаем ниже.
    record["sites"] = _carry_over_sites(path, data, arch, found, say)
    if record["sites"]:
        # «до патча» — это состояние ДО первого патча, а не до текущего:
        # иначе сверка откатa сравнивала бы с полупатченным файлом
        prev = read_sidecar(path) or {}
        record["sha256_before"] = prev.get("sha256_before") or record["sha256_before"]
    patches = []
    for site, off in todo:
        new = site.patch(data, off)
        # Длина места равна длине патча по построению. Для площадок, где
        # форма зависит от версии бинарника (x64_s1 в 1.6.6), site.length
        # — лишь значение по умолчанию и здесь врало бы.
        original = bytes(data[off:off + len(new)])
        patches.append((off, new))
        say(f"  {site.id}: 0x{off:X}  {hexsp(original)}  ->  {hexsp(new)}")
        record["sites"].append({"id": site.id, "offset": off,
                                "original": original.hex(), "patched": new.hex()})

    if check_only:
        say("режим --check: файл не изменён")
        return 0

    # Окно между подменой бинарника и записью sidecar закрываем намерением:
    # sidecar с полем "pending" кладётся ДО записи файла. Если процесс убьют
    # между шагами, следующий запуск увидит pending и не поверит ему как
    # готовому описанию (read_sidecar такой sidecar отбрасывает), но исходные
    # байты уже будут на диске — их хватит, чтобы снять патч вручную.
    record["pending"] = True
    write_sidecar(path, record)
    write_atomic_patched(path, patches, close_cb=close_cb)
    digest = hash_file(path)
    cur_size, cur_mtime = _file_stamp(path)
    record.pop("pending")
    record["sha256_after"] = digest
    record["size"] = cur_size
    record["mtime_ns"] = cur_mtime
    write_sidecar(path, record)
    _sync_version_json_file(path, say)
    say(f"готово. новый sha256={digest[:16]}…")
    announce_signature(path, say)
    return 0


def undo_patch(path, data, arch, found, say, close_cb=None):
    record = read_sidecar(path)
    patches = []
    done = []

    if record and not sidecar_matches(record, data, say, path=path):
        record = None

    data_len = len(data)
    if record and record.get("arch") == arch:
        for entry in record["sites"]:
            off, sid = entry["offset"], entry["id"]
            expect = bytes.fromhex(entry["patched"])
            # смещение из sidecar — данные с диска: битый или подменённый
            # sidecar не должен привести к записи за пределами файла
            if not (0 <= off and off + len(expect) <= data_len):
                print(f"  {sid}: смещение 0x{off:X} вне файла — пропущено",
                      file=sys.stderr)
                continue
            if bytes(data[off:off + len(expect)]) != expect:
                print(f"  {sid}: байты не совпадают с записанным патчем — "
                      f"пропущено", file=sys.stderr)
                continue
            orig = bytes.fromhex(entry["original"])
            patches.append((off, orig))
            say(f"  снят {sid} @0x{off:X}")
            done.append(sid)
        if not done:
            print("sidecar есть, но откатывать нечего", file=sys.stderr)
            return 1
    else:
        for f in found:
            if len(f.patched) != 1:
                continue
            off = f.patched[0]
            orig = f.site.restore(data, off)
            if orig is None:
                print(f"  {f.site.id}: откат требует sidecar (исходные байты "
                      f"не вычисляются) — пропущено", file=sys.stderr)
                continue
            patches.append((off, orig))
            say(f"  снят {f.site.id} @0x{off:X} (вычислено)")
            done.append(f.site.id)
        if not done:
            print("файл не пропатчен — откатывать нечего")
            return 0

    write_atomic_patched(path, patches, close_cb=close_cb)
    restored_digest = hash_file(path)
    if record and record.get("arch") == arch:
        expect = record.get("sha256_before")
        if expect and len(done) == len(record["sites"]):
            if restored_digest == expect:
                say("сверка: файл совпал с исходным до патча")
            else:
                print(f"  внимание: после откатa файл {restored_digest[:16]}… не совпал с "
                      f"исходным {expect[:16]}… — бинарник менялся после патча",
                      file=sys.stderr)
    keep_sidecar_for_rest(path, record, done)
    _sync_version_json_file(path, say)
    say(f"готово, sha256={restored_digest[:16]}…")
    announce_signature(path, say)
    return 0


def verify_restore(record, buf, done, found, say):
    """Сверка откатa с sha256_before из sidecar.

    Если sidecar снял все площадки, результат обязан побайтово совпасть с
    бинарником ДО патча. Не совпал — значит файл между патчем и откатом менял
    кто-то ещё (или площадок в sidecar не хватало). Это не повод отменять
    откат, но пользователь должен знать: сток не восстановлен.
    """
    expect = record.get("sha256_before")
    if not expect:
        return
    if len(done) != len(record["sites"]):
        return                    # частичный откат — сравнивать не с чем
    actual = hashlib.sha256(bytes(buf)).hexdigest()
    if actual == expect:
        say("сверка: файл совпал с исходным до патча")
    else:
        print(f"  внимание: после откатa файл {actual[:16]}… не совпал с "
              f"исходным {expect[:16]}… — бинарник менялся после патча",
              file=sys.stderr)


def keep_sidecar_for_rest(path, record, done):
    """После откатa sidecar либо удаляется, либо сужается до неснятых площадок.

    Если снялись все площадки, файл вернулся в сток — описания больше не нужны,
    и sidecar удаляется (он и так перезапишется при следующем патче).

    Если часть площадок снять не удалось (байты не совпали), терять их описание
    нельзя: в следующий раз вычисление может не сработать, а в sidecar лежат
    исходные байты. Оставляем только их.
    """
    sc = sidecar_path(path)
    if not os.path.isfile(sc):
        return
    if not record:
        # откат шёл вычислением — старый sidecar всё равно устарел
        os.unlink(sc)
        return
    left = [e for e in record.get("sites", []) if e["id"] not in done]
    if not left:
        os.unlink(sc)
        return
    record["sites"] = left
    record.pop("sha256_after", None)      # файл больше не совпадает с ним
    record["partial"] = True
    write_sidecar(path, record)
    print(f"в sidecar остались неснятые площадки: {[e['id'] for e in left]}",
          file=sys.stderr)


def sidecar_matches(record, data, say, path=None):
    """Подходит ли sidecar к ЭТОМУ файлу.

    Sidecar описывает конкретный бинарник по смещениям. Если agy обновился,
    смещения съедут и старый sidecar укажет в чужие байты. Поэтому сверяем
    sha256: не совпало — sidecar устарел.

    Sidecar без хеша (версии 1-2) не принимается: как раз он и опасен, потому
    что нечем проверить, к тому ли файлу он относится. Такой sidecar лучше
    проигнорировать, чем записать байты по чужим смещениям.
    """
    if record.get("partial"):
        # после частичного откатa файл уже не совпадает с sha256_after, но
        # каждая оставшаяся запись проверяется по своим байтам в undo_patch
        return True
    if record.get("pending"):
        # Патч прервался между записью файла и финальным sidecar: sha256_after
        # нет. Проверяем по байтам — если по всем смещениям лежит записанный
        # патч, файл всё-таки успел замениться, и откатывать можно. Если нет,
        # sidecar описывает патч, которого не случилось.
        ok = all(bytes(data[e["offset"]:e["offset"] + len(bytes.fromhex(e["patched"]))])
                 == bytes.fromhex(e["patched"]) for e in record.get("sites", []))
        if not ok:
            say("sidecar от прерванного патча не совпал с файлом — не доверяю")
        return ok
    expect = record.get("sha256_after")
    if not expect:
        say("sidecar без контрольной суммы (старый формат) — не доверяю, "
            "откат вычислением")
        return False
    actual = (hash_file(path) if (path and isinstance(data, mmap.mmap))
              else hashlib.sha256(data).hexdigest())
    if actual == expect:
        return True
    say(f"sidecar устарел (файл {actual[:16]}…, sidecar {expect[:16]}…) — "
        f"откат вычислением")
    return False


def notify(summary, body):
    """Показать уведомление пользователю, если он есть за рабочим столом.

    Автопатч работает из systemd/launchd, где stdout уходит в журнал. Без
    этого сообщения о неудаче после обновления agy никто не увидит: agy просто
    начнёт отвечать «Eligibility check failed», а причина будет лежать в
    journalctl. Молча выходим, если уведомлять нечем.
    """
    try:
        if sys.platform == "darwin":
            # osascript принимает одну строку AppleScript. json.dumps даёт
            # корректный строковый литерал (кавычки и обратные слэши
            # экранируются), НО по умолчанию экранирует и не-ASCII в \uXXXX,
            # а AppleScript такой escape не понимает — показал бы «а…»
            # буквально. Поэтому ensure_ascii=False.
            def lit(t):
                return json.dumps(t, ensure_ascii=False)
            _spawn(["osascript", "-e",
                    f"display notification {lit(body)} "
                    f'with title "agpatch" '
                    f"subtitle {lit(summary)}"], timeout=5)
            return
        if sys.platform.startswith("linux"):
            r = _spawn(["notify-send", "-a", "agpatch", "-u", "critical",
                        summary, body], timeout=5)
            if r.returncode == 0:
                return
    except (OSError, subprocess.SubprocessError):
        pass
    # последняя попытка — записать в stderr, его видно в журнале
    print(f"ВНИМАНИЕ: {summary}. {body}", file=sys.stderr)


_CACHE = {}


def _reset_caches():
    _CACHE.clear()


def _autostart_watched_paths():
    """Множество realpath, за которыми реально следит автопатч (или None)."""
    if "watched" in _CACHE:
        return _CACHE["watched"]
    home = os.path.expanduser("~")
    watched = None
    try:
        if sys.platform.startswith("linux"):
            unit = os.path.join(home, ".config", "systemd", "user", "agpatch.path")
            if os.path.isfile(unit):
                watched = set()
                with open(unit, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        line = line.strip()
                        for key in ("PathChanged=", "PathModified="):
                            if line.startswith(key):
                                val = line[len(key):].strip()
                                if val:
                                    watched.add(os.path.realpath(val))
        elif sys.platform == "darwin":
            plist = os.path.join(home, "Library", "LaunchAgents",
                                 "io.github.agpatch.plist")
            if os.path.isfile(plist):
                with open(plist, "r", encoding="utf-8", errors="replace") as f:
                    text = f.read()
                m = re.search(r"<key>WatchPaths</key>\s*<array>(.*?)</array>",
                              text, re.S)
                if m:
                    watched = {os.path.realpath(p.strip())
                               for p in re.findall(r"<string>(.*?)</string>",
                                                   m.group(1))
                               if p.strip()}
    except OSError:
        watched = None
    _CACHE["watched"] = watched
    return watched


def _path_is_watched(path):
    """True/False если юнит слежения разобран, иначе None."""
    watched = _autostart_watched_paths()
    if watched is None:
        return None
    return os.path.realpath(path) in watched


def _managed_paths():
    if "managed" not in _CACHE:
        try:
            managed = {os.path.realpath(p) for p in autodetect_all()}
        except SystemExit:
            managed = set()
        managed.update(os.path.realpath(p) for p in ls_autodetect())
        _CACHE["managed"] = managed
    return _CACHE["managed"]


def _autostart_tail(path, managed_default=True):
    state = autostart_state()
    watched = _path_is_watched(path)
    if watched is True:
        return f" · автопатч {state}"
    if watched is False:
        if state.startswith("включён"):
            return " · не в списке слежения (перезапустите install.sh)"
        return ""
    if managed_default and os.path.realpath(path) in _managed_paths():
        return f" · автопатч {state}"
    return ""


def _binary_state_key(found):
    patched = [f for f in found if f.patched]
    stock = [f for f in found if f.stock]
    total = len(found)
    if any(f.total != 1 for f in found):
        return "unknown"
    if len(patched) == total:
        return "patched"
    if len(stock) == total:
        return "stock"
    return "partial"


def status_line(path, data, arch, found, syms):
    """Одна строка для человека: что с патчем и включён ли автопатч."""
    patched = [f for f in found if f.patched]
    total = len(found)
    key = _binary_state_key(found)
    if key == "unknown":
        # Сюда попадаем и после обновления agy, и на чужом файле. Это не
        # «частичный патч», а «сигнатура не совпала» — и это важно различать.
        state = "сигнатура не найдена (новая версия agy?)"
    elif key == "patched":
        state = "патч на месте"
    elif key == "stock":
        state = "НЕ пропатчен"
    else:
        state = f"патч частичный ({len(patched)} из {total})"
    tail = _autostart_tail(path, managed_default=True)
    return (f"{state}: {path} ({arch}, {len(data) // 1024 // 1024} МБ){tail}")


def _binary_json_entry(kind, path, data, arch, fmt, found, syms):
    sites = []
    for f in found:
        sites.append({
            "id": f.site.id,
            "desc": f.site.desc,
            "state": f.state,
            "mode": f.mode,
            "count": f.total,
            "offset": f.offset,
            "patched": bool(f.patched),
            "stock": bool(f.stock),
        })
    return {
        "kind": kind,
        "path": path,
        "format": fmt,
        "arch": arch,
        "size": len(data),
        "sha256": (hash_file(path) if isinstance(data, mmap.mmap) else sha256(data)),
        "state": _binary_state_key(found),
        "pclntab_ok": bool(syms.ok),
        "autostart": autostart_state(),
        "watched": _path_is_watched(path),
        "sites": sites,
    }


def _ide_json_entry(path, data):
    return {
        "kind": "ide",
        "path": path,
        "format": "js",
        "arch": None,
        "size": len(data),
        "sha256": (hash_file(path) if isinstance(data, mmap.mmap) else sha256(data)),
        "state": ide_state(data),
        "autostart": autostart_state(),
        "watched": _path_is_watched(path),
    }


def autostart_state():
    """Включён ли автозапуск, коротко: 'включён', 'выключен', 'macOS', ..."""
    if "autostart" in _CACHE:
        return _CACHE["autostart"]
    result = "неизвестно"
    try:
        if sys.platform == "darwin":
            r = _spawn(["launchctl", "print", f"gui/{os.getuid()}/io.github.agpatch"],
                       text=True, timeout=5)
            result = "включён (launchd)" if r.returncode == 0 else "выключен"
        elif sys.platform.startswith("linux"):
            units = []
            for u in ("agpatch.service", "agpatch.path"):
                r = _spawn(["systemctl", "--user", "is-enabled", u],
                           text=True, timeout=5)
                units.append(r.stdout.strip() == "enabled")
            result = "включён (systemd)" if any(units) else "выключен"
        elif os.name == "nt":
            r = _spawn(["schtasks", "/Query", "/TN", "agpatch"], text=True)
            result = "включён (schtasks)" if r.returncode == 0 else "выключен"
    except (OSError, subprocess.SubprocessError):
        pass
    _CACHE["autostart"] = result
    return result


def announce_signature(path, say):
    msg = resign_macos(path)
    if msg:
        say(f"подпись: {msg}")


def report(path, data, arch, fmt, found, syms, say):
    say(f"файл:    {path}")
    say(f"формат:  {fmt}, {arch}, {len(data)} байт")
    digest = hash_file(path) if isinstance(data, mmap.mmap) else sha256(data)
    say(f"sha256:  {digest[:16]}…")
    if not syms.ok:
        say("pclntab: не разобран — площадки ищутся по всему файлу (менее строго)")
    for f in found:
        # mode («по символам» / «по шаблону») печатаем сознательно: если
        # pclntab перестанет разбираться, площадки тихо найдутся байтовыми
        # шаблонами, и без этой пометки откат на менее строгий путь незаметен
        off = f.offset
        mark = ""
        if off is not None and (f.site.means or f.site.means_patched):
            why = meaning_failure(f.site, data, off, bool(f.patched))
            mark = " смысл: ok" if why is None else f" смысл: ОТКАЗ ({why})"
        say(f"  {f.site.id:9} {f.site.desc:44} {f.state:32}{mark} {f.mode}")


def _force_utf8_console():
    """Не падать на кириллице в консоли Windows.

    В Windows stdout по умолчанию — cp1252 (или cp866 в русской локали), и
    любой print с кириллицей бросает UnicodeEncodeError: программа падала
    ещё до того, как что-то сделала. Переводим оба потока в utf-8, а там,
    где консоль не умеет utf-8, — заменяем непечатаемое, но не падаем.
    """
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        # Обычный путь: reconfigure есть с Python 3.7.
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
            continue
        except (AttributeError, ValueError, OSError):
            pass
        # Python 3.6: reconfigure ещё нет, но поток можно пересобрать поверх
        # того же буфера. Без этого на 3.6 кириллица обрушивала вывод.
        try:
            buf = stream.buffer
        except AttributeError:
            continue
        try:
            setattr(sys, name, io.TextIOWrapper(
                buf, encoding="utf-8", errors="replace", line_buffering=True))
        except (ValueError, OSError):
            pass


def main():
    _force_utf8_console()
    ap = argparse.ArgumentParser(
        description="Патч клиентских проверок региона в Antigravity: CLI (agy, "
                    "Go-бинарник) и IDE (main.js). Linux/macOS/Windows, "
                    "x86-64 и ARM64.")
    ap.add_argument("path", nargs="?",
                    help="путь к бинарнику agy или к main.js IDE "
                         "(по умолчанию ищутся автоматически)")
    ap.add_argument("--ide", action="store_true",
                    help="работать с Antigravity IDE вместо CLI")
    ap.add_argument("--ls", action="store_true",
                    help="работать с бинарниками language_server (VS Code / IDE)")
    ap.add_argument("--all", action="store_true",
                    help="CLI, IDE и language_server сразу")
    ap.add_argument("--check", action="store_true", help="только показать состояние")
    ap.add_argument("--restore", action="store_true", help="снять патч")
    ap.add_argument("--quiet", action="store_true",
                    help="молчать, если патч уже на месте (для автопатча)")
    ap.add_argument("--version", action="version",
                    version=f"agpatch {VERSION}")
    ap.add_argument("--status", action="store_true",
                    help="одна строка: пропатчен ли бинарник и включён ли автопатч")
    ap.add_argument("--doctor", action="store_true",
                    help="диагностика системы: права, цели, автопатч и статусы")
    ap.add_argument("--json", action="store_true",
                    help="машиночитаемый вывод JSON для --status, --check или --doctor")
    ap.add_argument("--no-notify", action="store_true",
                    help="не показывать уведомление при неудаче")
    ap.add_argument("--print-path", action="store_true",
                    help="напечатать основной найденный бинарник и выйти (для установщика)")
    ap.add_argument("--print-paths", action="store_true",
                    help="напечатать все найденные бинарники agy по одному на строку")
    ap.add_argument("--print-ide-path", action="store_true",
                    help="напечатать main.js IDE и выйти (пусто, если IDE нет)")
    ap.add_argument("--print-ls-path", action="store_true",
                    help="напечатать найденные language_server по одному на строку")
    ap.add_argument("--gui", action="store_true",
                    help="открыть простое графическое окно (tkinter)")
    args = ap.parse_args()
    if args.gui:
        return _run_gui()
    double_clicked = (getattr(sys, "frozen", False) and os.name == "nt"
                      and len(sys.argv) == 1)
    if double_clicked:
        # При двойном клике по agpatch.exe без флагов патчим всё и ждём Enter,
        # иначе окно консоли закроется раньше, чем пользователь увидит вывод.
        args.all = True

    try:
        return _dispatch(ap, args)
    finally:
        if double_clicked:
            try:
                input("\nНажмите Enter для выхода...")
            except EOFError:
                pass


def _run_gui():
    try:
        import threading
        import tkinter as tk
        from tkinter import scrolledtext
    except ImportError:
        sys.exit("tkinter не установлен — используйте CLI: agpatch --all")

    base_cmd = ([sys.executable] if getattr(sys, "frozen", False)
                else [sys.executable, os.path.abspath(__file__)])

    root = tk.Tk()
    root.title("agpatch — Antigravity Region Bypass")
    root.geometry("680x420")

    top = tk.Frame(root, padx=10, pady=10)
    top.pack(fill=tk.X)

    out = scrolledtext.ScrolledText(root, wrap=tk.WORD, font=("Consolas", 10))
    out.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))

    buttons = []

    def append(text):
        out.insert(tk.END, text)
        out.see(tk.END)

    def run_action(flags):
        for b in buttons:
            b.config(state=tk.DISABLED)
        out.delete("1.0", tk.END)
        append(f"$ agpatch {' '.join(flags)}\n\n")

        def worker():
            try:
                r = subprocess.run(
                    base_cmd + flags,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    universal_newlines=True, encoding="utf-8", errors="replace",
                )
                msg = (r.stdout or "") + f"\n[код выхода: {r.returncode}]\n"
            except Exception as e:
                msg = f"Ошибка запуска: {e}\n"
            root.after(0, lambda: finish(msg))

        def finish(msg):
            append(msg)
            for b in buttons:
                b.config(state=tk.NORMAL)

        threading.Thread(target=worker, daemon=True).start()

    for title, flags in (
        ("Пропатчить всё (--all)", ["--all"]),
        ("Проверить (--all --check)", ["--all", "--check"]),
        ("Откатить (--all --restore)", ["--all", "--restore"]),
    ):
        btn = tk.Button(top, text=title, padx=10, pady=5,
                        command=lambda f=flags: run_action(f))
        btn.pack(side=tk.LEFT, padx=(0, 8))
        buttons.append(btn)

    root.after(100, lambda: run_action(["--all", "--check"]))
    root.mainloop()
    return 0


def _run_doctor(args):
    """Краткая диагностика окружения, прав и всех найденных целей."""
    entries = []
    saved_all = args.all
    saved_status = args.status
    args.all = True
    args.status = True
    try:
        for one in (_run_cli_for, _run_ide_for, _run_ls_for):
            one(args, json_out=entries)
    finally:
        args.all = saved_all
        args.status = saved_status

    for e in entries:
        e["writable"] = os.access(e["path"], os.W_OK)

    watched = _autostart_watched_paths()
    info = {
        "version": VERSION,
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "autostart": autostart_state(),
        "watched_count": len(watched) if watched is not None else None,
        "targets": entries,
    }
    bad = any(e["state"] in ("unknown", "ambiguous") or not e["writable"]
              for e in entries)
    if args.json:
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 1 if bad else 0

    print(f"agpatch {info['version']} · Python {info['python']} · {info['platform']}")
    wc = (f", путей слежения: {info['watched_count']}"
          if info["watched_count"] is not None else "")
    print(f"автопатч: {info['autostart']}{wc}")
    if not entries:
        print("цели: не найдено (agy / Antigravity IDE / language_server)")
        return 0
    for e in entries:
        w = "rw" if e["writable"] else "ro!"
        watch = ("auto" if e.get("watched") is True
                 else "unwatched" if e.get("watched") is False
                 else "?")
        print(f"  [{e['kind']}] {e['state']:9} ({w}, {watch}) {e['path']}")
    return 1 if bad else 0


def _dispatch(ap, args):
    _reset_caches()
    if args.doctor:
        return _run_doctor(args)
    if args.json and not (args.status or args.check):
        ap.error("--json поддерживается вместе с --status, --check или --doctor")

    if args.print_path:
        # install.sh подставляет этот путь в юниты, чтобы они следили ровно
        # за тем файлом, который патчит сам инсталлятор
        print(os.path.abspath(os.path.expanduser(args.path or autodetect())))
        return 0

    if args.print_paths:
        paths = ([os.path.abspath(os.path.expanduser(args.path))]
                 if args.path else [os.path.abspath(p) for p in autodetect_all()])
        for p in paths:
            print(p)
        return 0

    if args.print_ide_path:
        found = ide_autodetect(args.path)
        print(os.path.abspath(found) if found else "")
        return 0 if found else 1

    if args.print_ls_path:
        paths = ([os.path.abspath(os.path.expanduser(args.path))]
                 if args.path else [os.path.abspath(p) for p in ls_autodetect()])
        for p in paths:
            print(p)
        return 0 if paths else 1

    # --all обрабатывает все продукты и возвращает худший код: иначе
    # сломанный IDE/LS скрылся бы за успехом CLI. Позиционный путь при этом
    # запрещён: он бессмыслен, когда продуктов несколько.
    json_out = [] if args.json else None
    if args.all:
        if args.path:
            ap.error("с --all путь не указывается: CLI, IDE и language_server "
                     "ищутся сами (для одного продукта используйте путь без --all)")
        rc = 0
        for one in (_run_cli_for, _run_ide_for, _run_ls_for):
            rc = max(rc, one(args, json_out=json_out))
        if json_out is not None:
            print(json.dumps(json_out, ensure_ascii=False, indent=2))
        return rc

    if args.ide:
        rc = _run_ide_for(args, json_out=json_out)
    elif args.ls:
        rc = _run_ls_for(args, json_out=json_out)
    else:
        rc = _run_cli_for(args, json_out=json_out)
    if json_out is not None:
        print(json.dumps(json_out, ensure_ascii=False, indent=2))
    return rc


def _cli_targets(args):
    if args.path:
        return [os.path.abspath(os.path.expanduser(args.path))]
    return [os.path.abspath(p) for p in autodetect_all()]


def _ide_target(args):
    found = ide_autodetect(args.path)
    return os.path.abspath(found) if found else None


def _ls_targets(args):
    if args.path:
        return [os.path.abspath(os.path.expanduser(args.path))]
    return [os.path.abspath(p) for p in ls_autodetect()]


def _run_ls_for(args, json_out=None):
    paths = _ls_targets(args)
    if not paths:
        msg = ("language_server не найден. Укажите путь вручную: "
               "agpatch --ls /путь/к/language_server")
        if args.all:
            return 0
        print(msg, file=sys.stderr)
        return 1
    rc = 0
    for path in paths:
        if not os.path.isfile(path):
            sys.exit(f"нет файла: {path}")
        if args.status or args.check:
            one_rc = _run(path, args, optional_missing=True,
                          kind="language_server", json_out=json_out)
        else:
            with FileLock(path):
                one_rc = _run(path, args, optional_missing=True,
                              kind="language_server", json_out=json_out)
        rc = max(rc, one_rc)
    return rc


def _run_cli_for(args, json_out=None):
    try:
        paths = _cli_targets(args)
    except SystemExit:
        if args.all:
            return 0
        raise
    rc = 0
    for path in paths:
        if not os.path.isfile(path):
            sys.exit(f"нет файла: {path}")

        # Блокировка берётся ДО чтения: иначе два процесса могут прочитать один
        # и тот же исходный файл, и второй запишет поверх первого
        if args.status or args.check:
            one_rc = _run(path, args, kind="cli", json_out=json_out)
        else:
            with FileLock(path):
                one_rc = _run(path, args, kind="cli", json_out=json_out)
        rc = max(rc, one_rc)
    return rc


def _run_ide_for(args, json_out=None):
    path = _ide_target(args)
    if not path:
        msg = ("Antigravity IDE не найдена. Если она установлена нестандартно, "
               "укажите путь к main.js: agpatch --ide /путь/resources/app/out/main.js")
        # IDE нет — для --all это норма, а не ошибка: у большинства стоит
        # только CLI. Код возврата не должен зависеть от --quiet: молчание
        # влияет на вывод, а не на смысл результата.
        if args.all:
            return 0
        print(msg, file=sys.stderr)
        return 1
    with open(path, "rb") as f:
        data = f.read()
    say = (lambda *x: None) if args.quiet else print
    if args.status:
        if json_out is not None:
            json_out.append(_ide_json_entry(path, data))
        else:
            print(ide_status_line(path, data))
        return 0
    if args.check:
        state = ide_state(data)
        if json_out is not None:
            json_out.append(_ide_json_entry(path, data))
        else:
            say(f"файл:    {path}")
            say(f"размер:  {len(data)} байт")
            say(f"sha256:  {sha256(data)[:16]}…")
            say(f"состояние: {state}")
        return 0 if state in ("stock", "patched") else 1
    with FileLock(path):
        with open(path, "rb") as f:
            data = f.read()
        if args.restore:
            return ide_restore(path, data, say)
        return ide_apply(path, data, say)


def _run(path, args, optional_missing=False, kind="cli", json_out=None):
    # Быстрый пропуск неизменённых файлов в фоновом режиме (--quiet):
    # если size и mtime_ns совпадают с sidecar, файл уже пропатчен и
    # не обновлялся — не нужно ни открывать его, ни разбирать pclntab.
    if (args.quiet and not args.check and not args.restore
            and not args.status and json_out is None
            and _fast_skip_unchanged(path)):
        return 0

    say = (lambda *x: None) if args.quiet else print
    mf = _MappedFile(path)
    with mf as data:
        try:
            arch, fmt = detect_arch(data)
        except ValueError as e:
            sys.exit(f"{path}: {e}")

        syms = GoSymbols(data)
        found = scan(data, arch, syms)
        if optional_missing:
            # В отдельном language_server часть CLI-проверок (например, handleAuthResult)
            # может отсутствовать: патчим все однозначно найденные площадки, если
            # нашлась хотя бы одна и нет неоднозначных совпадений.
            ambiguous = [f.site.id for f in found if f.total > 1]
            matched = [f for f in found if f.total == 1]
            active = matched if (matched and not ambiguous) else found
        else:
            active = found

        if json_out is not None:
            json_out.append(_binary_json_entry(kind, path, data, arch, fmt, active, syms))
            if args.status:
                return 0
            return 1 if any(f.total != 1 for f in active) else 0

        # --status печатает ровно одну строку, поэтому отчёт не нужен;
        # на --quiet не тратим время на sha256 всего файла ради пустого print
        if not args.status and not args.quiet:
            report(path, data, arch, fmt, active, syms, say)

        if args.status:
            print(status_line(path, data, arch, active, syms))
            return 0

        missing = [f.site.id for f in active if f.total != 1]
        if missing:
            msg = (f"площадки не найдены однозначно: {missing}. Версия изменилась — "
                   f"нужна новая сигнатура (см. README). Файл не изменён.")
            print(msg, file=sys.stderr)
            # Тихо сломаться после обновления agy — худший исход: человек узнает
            # об этом, только когда агент начнёт отвечать «Eligibility check failed»
            if not args.no_notify:
                notify("agy не пропатчен после обновления", msg)
            return 1

        # Матрица проверок дешёвая (десятки миллисекунд) и отвечает на другой
        # вопрос: понял ли патчер, что перед ним. Печатаем при --check; при
        # обычном запуске она работает молча, но её отказ останавливает запись.
        checks = selftest(data, syms, active)
        if args.check:
            print_selftest(say, checks)
        if any(critical and not ok for critical, ok, _n, _d in checks):
            msg = ("self-test не пройден: файл не изменён. Значит, патчер не "
                   "уверен, что понял бинарник, — сообщите об ошибке.")
            print(msg, file=sys.stderr)
            if not args.no_notify:
                notify("agy не пропатчен: self-test не пройден", msg)
            return 3

        close_cb = mf.close if isinstance(data, mmap.mmap) else None
        if args.restore:
            return undo_patch(path, data, arch, active, say, close_cb=close_cb)
        rc = apply_patch(path, data, arch, active, say, args.check, close_cb=close_cb)
        # Если файл уже был пропатчен, но в старом sidecar ещё нет size/mtime_ns,
        # дописываем штамп после проверки sha256_after, чтобы следующие --quiet
        # срабатывали мгновенно.
        if (rc == 0 and not args.check and all(f.patched for f in active)
                and mf._mm is not None):
            rec = read_sidecar(path)
            if rec and not rec.get("partial") and (
                    not isinstance(rec.get("size"), int)
                    or not isinstance(rec.get("mtime_ns"), int)):
                if sidecar_matches(rec, data, lambda *x: None, path=path):
                    cur_size, cur_mtime = _file_stamp(path)
                    rec["size"] = cur_size
                    rec["mtime_ns"] = cur_mtime
                    write_sidecar(path, rec)
        return rc


if __name__ == "__main__":
    sys.exit(main())
