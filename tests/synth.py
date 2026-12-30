"""Сборка синтетических бинарников для тестов.

Настоящий agy весит 272 МБ и в тестах не нужен: патчер работает с тремя
форматами контейнеров, и все три можно собрать в памяти за миллисекунды.
Проверяем мы не «agy патчится», а разбор формата, поиск площадок, откат и
работу с sidecar — на маленьком файле это делается точно так же.

Байты площадок взяты с реального бинарника agy 1.5.22 (сняты `--restore`
и сверены с дизассемблером), а не написаны по памяти.

Здесь собираются:
  * ELF64 (x64 и arm64) и ELF32 — с одной секцией .text;
  * PE32+ (x64) и PE32 — с секцией .text, где SizeOfRawData > VirtualSize;
  * Mach-O 64 (arm64) и 32-битный Mach-O — с секцией __text;
  * корректный pclntab с заданными именами функций.
"""
import struct

# ══════════════════════════════════════════════════════════════════════════
#  Байты площадок (сверены с agy 1.5.22)
# ══════════════════════════════════════════════════════════════════════════

def _h(s):
    return bytes.fromhex(s.replace(" ", ""))


# x64, площадка 1: test rbx,rbx ; jne fail ; cmp byte [rax+8],0 ; je fail
#   реальный контекст: 48 85 db 75 44 | 80 78 08 00 74 3e | 48 8b 54 24 78
X64_S1_STOCK = _h("4885db7544 80780800 743e 488b542478 488950")
X64_S1_PATCHED = _h("4885db7544 c6400801 9090 488b542478 488950")
X64_S1_INNER = 5            # смещение площадки (cmp) внутри сигнатуры

# x64, площадка 1 в 1.6.6: компилятор вставил `66 90` (nop) между cmp и je:
#   80 78 08 00 66 90 74 47   (было 80 78 08 00 74 3a)
# Длина площадки 8 вместо 6.
X64_S1N_STOCK = _h("4885db7544 80780800 6690 7447 488b542478 488950")
X64_S1N_PATCHED = _h("4885db7544 c6400801 90909090 488b542478 488950")

# x64, площадка 2: реальный контекст
#   48 85 c0 0f 85 54 03 00 00 | 48 85 c9 0f 84 1e 02 00 00 |
#   80 79 08 00 0f 85 14 02 00 00 | 48 89 c8
X64_S2_STOCK = _h(
    "4885c00f8554030000 4885c90f841e020000"
    "80790800 0f8514020000 4889c8")
X64_S2_PATCHED = _h(
    "4885c00f8554030000 4885c90f841e020000"
    "c6410801 e915020000 90 4889c8")
X64_S2_INNER = 18           # смещение площадки (cmp) внутри сигнатуры

# ARM64, площадка 1: ldrb w3,[x0,#8] ; tbz w3,#0,skip ; ldp/stp
#   03 20 40 39 = ldrb w3,[x0,#8]       a3 01 00 36 = tbz w3,#0,+52
ARM_A1_STOCK = _h("03204039 a3010036 e31348a9 031006a9")
ARM_A1_PATCHED = _h("23008052 03200039 e31348a9 031006a9")

# ARM64, площадка 2: ldrb w2,[x0,#8] ; tbnz w2,#0,eligible ; bl ...
#   02 20 40 39 = ldrb w2,[x0,#8]       42 0c 00 37 = tbnz w2,#0,+0x18c
ARM_A2_STOCK = _h(
    "02204039 420c0037 0025ff97"
    "e0870ea9 e28f0fa9 e49710a9 e69f11a9")
ARM_A2_PATCHED = _h(
    "22008052 420c0037 0025ff97"
    "e0870ea9 e28f0fa9 e49710a9 e69f11a9")


# ══════════════════════════════════════════════════════════════════════════
#  Площадки unified-входа (agy 1.6.x)
# ══════════════════════════════════════════════════════════════════════════
#
# Этих функций в 1.5.22 ещё нет: новый вход с выбором плана появился в 1.6.
# Байты сняты с agy 1.6.4 (linux_amd64) через pclntab и сверены дизассемблером:
#
#   u1 unifiedLoginFlow.usesLoginPlanSelection — mov eax,1; ret
#   u2 (*unifiedLoginFlow).usesLoginPlanSelection — проверка nil и mov eax,1
#   u3 checkFreeTierEligibility — lea r12,[rsp-0x98]; ...
#   u4 ValidateConsumerPlan — call ProbeConsumerAccess; test rax,rax; je ok
#   u5 (*Store).HasEligibilityBlock — test rax,rax; je; ...; setne al
#   u6 (*Store).ShouldStartUnifiedPlanSelection — та же форма, другой пролог
#
# Все шесть — необязательные: в 1.5.x их нет, и это не ошибка поиска.

UNIFIED = [
    ("authclient.unifiedLoginFlow.usesLoginPlanSelection",
     "b801000000 c3", "31c0 909090 c3"),
    ("authclient.(*unifiedLoginFlow).usesLoginPlanSelection",
     "b801000000 5d c3", "31c0 5d c3 909090"),
    ("authclient.checkFreeTierEligibility",
     "4c8da42468ffffff", "31c0c3 9090909090"),
    ("authclient.ValidateConsumerPlan",
     "4885c0 0f8486000000", "4885c0 e987000000 90"),
    ("store.(*Store).HasEligibilityBlock",
     "4885c0 741f", "31c0c3 9090"),
    ("store.(*Store).ShouldStartUnifiedPlanSelection",
     "4885c0 7434", "31c0c3 9090"),
]

UNIFIED_NAMES = [
    b"google3/third_party/jetski/language_server/auth_client/authclient."
    b"unifiedLoginFlow.usesLoginPlanSelection",
    b"google3/third_party/jetski/language_server/auth_client/authclient."
    b"(*unifiedLoginFlow).usesLoginPlanSelection",
    b"google3/third_party/jetski/language_server/auth_client/authclient."
    b"checkFreeTierEligibility",
    b"google3/third_party/jetski/language_server/auth_client/authclient."
    b"ValidateConsumerPlan",
    b"google3/third_party/jetski/cli/store/store.(*Store).HasEligibilityBlock",
    b"google3/third_party/jetski/cli/store/store."
    b"(*Store).ShouldStartUnifiedPlanSelection",
]


# ══════════════════════════════════════════════════════════════════════════
#  pclntab
# ══════════════════════════════════════════════════════════════════════════

HEADER_SIZE = 72            # pcHeader: 8 байт до nfunc + 8 полей u64 ... ровно 0x48


def pclntab(names, entries, min_lc=1, text_start=0):
    """Корректный pcHeader с настоящими именами функций.

    Раскладка (Go 1.20+, magic 0xfffffff1):
        0x00 magic u32   0x06 minLC u8   0x07 ptrSize u8
        0x08 nfunc u64   0x10 nfiles u64
        0x18 textStart u64  0x20 funcnameOff u64
        0x28 cuOffset u64   0x30 filetabOff u64
        0x38 pctabOffset u64 0x40 pclnOffset u64

    Порядок блоков — как у настоящего Go: funcname идёт раньше functab
    (иначе funcnameOff > pclnOff и заголовок отвергается), а записи _func
    лежат ПОСЛЕ functab. Отсюда важное следствие: funcoff в записи functab
    отсчитывается от НАЧАЛА functab, а не от начала pclntab — проверено на
    настоящем agy 1.5.22 (ft=0x3CB56B0, namebase=0x1914C28, funcoff=0x187DE8
    указывает именно в записи после functab).

    entries — entryoff (смещений функции от начала .text); задаёт порядок
    записей functab, поэтому должен быть неубывающим.
    """
    nfunc = len(names)
    func_struct_size = 8
    names_block = HEADER_SIZE                       # funcname сразу за заголовком

    name_blob = b""
    name_offsets = []
    for nm in names:
        name_offsets.append(len(name_blob))
        name_blob += nm + b"\0"

    functab_block = names_block + len(name_blob)    # сюда указывает pclnOffset
    funcs_block = functab_block + nfunc * 8         # записи _func — после functab

    header = bytearray(HEADER_SIZE)
    struct.pack_into("<I", header, 0x00, 0xFFFFFFF1)
    header[0x06] = min_lc
    header[0x07] = 8
    struct.pack_into("<Q", header, 0x08, nfunc)
    struct.pack_into("<Q", header, 0x10, 1)
    struct.pack_into("<Q", header, 0x18, text_start)
    struct.pack_into("<Q", header, 0x20, names_block)      # funcnameOff
    struct.pack_into("<Q", header, 0x28, 0)
    struct.pack_into("<Q", header, 0x30, 0)
    struct.pack_into("<Q", header, 0x38, 0)
    struct.pack_into("<Q", header, 0x40, functab_block)    # pclnOffset

    funcs = bytearray()
    for i, entry in enumerate(entries):
        # запись _func: entryoff u32 + nameoff i32 (остальное не нужно)
        funcs += struct.pack("<Ii", entry, name_offsets[i])

    functab = bytearray()
    for i in range(nfunc):
        # funcoff — смещение _func ОТ functab; первая запись идёт сразу за ним
        funcoff = nfunc * 8 + i * func_struct_size
        functab += struct.pack("<II", entries[i], funcoff)

    return (bytes(header) + name_blob + bytes(functab) + bytes(funcs))


# ══════════════════════════════════════════════════════════════════════════
#  Контейнеры
# ══════════════════════════════════════════════════════════════════════════

def elf(text_body, ei_class=2, machine=None, endian=1):
    """ELF с одной секцией .text; возвращает байты файла."""
    if machine is None:
        machine = 0x3E if ei_class == 2 else 0x03   # x86-64 / i386
    is32 = ei_class == 1
    shentsize = 40 if is32 else 64
    shnum = 3                    # null, .text, .shstrtab
    shstrndx = 2

    shstr = b"\0.text\0.shstrtab\0"
    text_off = 0x1000
    shstr_off = text_off + len(text_body)
    shoff = shstr_off + len(shstr)
    total = shoff + shnum * shentsize

    buf = bytearray(total)
    buf[0:4] = b"\x7fELF"
    buf[4] = ei_class
    buf[5] = endian
    buf[6] = 1                   # EI_VERSION
    struct.pack_into("<H", buf, 16, 1)          # e_type = ET_REL
    struct.pack_into("<H", buf, 18, machine)
    struct.pack_into("<I", buf, 20, 1)          # e_version
    if is32:
        struct.pack_into("<I", buf, 0x20, shoff)
        struct.pack_into("<H", buf, 0x2E, shentsize)
        struct.pack_into("<H", buf, 0x30, shnum)
        struct.pack_into("<H", buf, 0x32, shstrndx)
        fmt, addr_off, off_off, size_off = "<I", 0x0C, 0x10, 0x14
    else:
        struct.pack_into("<Q", buf, 0x28, shoff)
        struct.pack_into("<H", buf, 0x3A, shentsize)
        struct.pack_into("<H", buf, 0x3C, shnum)
        struct.pack_into("<H", buf, 0x3E, shstrndx)
        fmt, addr_off, off_off, size_off = "<Q", 0x10, 0x18, 0x20

    buf[text_off:text_off + len(text_body)] = text_body
    buf[shstr_off:shstr_off + len(shstr)] = shstr

    def section(i, nameoff, stype, addr, off, size):
        o = shoff + i * shentsize
        struct.pack_into("<I", buf, o, nameoff)
        struct.pack_into("<I", buf, o + 4, stype)
        struct.pack_into(fmt, buf, o + addr_off, addr)
        struct.pack_into(fmt, buf, o + off_off, off)
        struct.pack_into(fmt, buf, o + size_off, size)

    section(1, 1, 1, text_off, text_off, len(text_body))     # .text
    section(2, 7, 3, shstr_off, shstr_off, len(shstr))       # .shstrtab
    return bytes(buf)


def pe(text_body, pe32plus=True, machine=None):
    """PE с секцией .text; SizeOfRawData больше VirtualSize на выравнивание."""
    if machine is None:
        machine = 0x8664 if pe32plus else 0x14C
    optsz = 240 if pe32plus else 224
    raw_ptr = 0x400
    virt_size = len(text_body)
    raw_size = (virt_size + 0x1FF) & ~0x1FF     # выравнивание до 512 байт
    base = 0x140000000 if pe32plus else 0x400000

    sect_at = 0x80 + 0x18 + optsz               # DOS + COFF + опции
    total = max(raw_ptr + raw_size, sect_at + 40) + 16
    buf = bytearray(total)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", buf, 0x84, machine)
    struct.pack_into("<H", buf, 0x86, 1)        # NumberOfSections
    struct.pack_into("<H", buf, 0x94, optsz)    # SizeOfOptionalHeader
    opt = 0x98
    struct.pack_into("<H", buf, opt, 0x20B if pe32plus else 0x10B)
    if pe32plus:
        struct.pack_into("<Q", buf, opt + 24, base)
    else:
        struct.pack_into("<I", buf, opt + 28, base)

    o = sect_at
    buf[o:o + 8] = b".text\0\0\0"
    struct.pack_into("<I", buf, o + 8, virt_size)    # VirtualSize
    struct.pack_into("<I", buf, o + 12, 0x1000)      # VirtualAddress
    struct.pack_into("<I", buf, o + 16, raw_size)    # SizeOfRawData
    struct.pack_into("<I", buf, o + 20, raw_ptr)     # PointerToRawData
    buf[raw_ptr:raw_ptr + virt_size] = text_body
    return bytes(buf)


def macho(text_body, is64=True, cputype=None):
    """Mach-O с сегментом __TEXT, содержащим секцию __text."""
    if cputype is None:
        cputype = 0x0100000C if is64 else 0x7    # arm64 / i386
    seg_cmd = 0x19 if is64 else 0x1
    seg_size = (72 + 80) if is64 else (56 + 68)  # сегмент + одна секция
    text_off = 32 + seg_size
    total = text_off + len(text_body)
    buf = bytearray(total)
    buf[0:4] = b"\xcf\xfa\xed\xfe" if is64 else b"\xce\xfa\xed\xfe"
    struct.pack_into("<I", buf, 4, cputype)
    struct.pack_into("<I", buf, 8, 0)            # cpusubtype
    struct.pack_into("<I", buf, 12, 2)           # MH_EXECUTE
    struct.pack_into("<I", buf, 16, 1)           # ncmds
    struct.pack_into("<I", buf, 20, seg_size)    # sizeofcmds

    off = 32
    struct.pack_into("<I", buf, off, seg_cmd)
    struct.pack_into("<I", buf, off + 4, seg_size)
    buf[off + 8:off + 24] = b"__TEXT".ljust(16, b"\0")      # segname
    if is64:
        struct.pack_into("<Q", buf, off + 24, 0)          # vmaddr
        struct.pack_into("<Q", buf, off + 32, total)      # vmsize
        struct.pack_into("<Q", buf, off + 40, 0)          # fileoff
        struct.pack_into("<Q", buf, off + 48, total)      # filesize
        struct.pack_into("<I", buf, off + 56, 7)          # maxprot
        struct.pack_into("<I", buf, off + 60, 5)          # initprot
        struct.pack_into("<I", buf, off + 64, 1)          # nsects
        struct.pack_into("<I", buf, off + 68, 0)          # flags
        sect = off + 72
        buf[sect:sect + 16] = b"__text".ljust(16, b"\0")
        buf[sect + 16:sect + 32] = b"__TEXT".ljust(16, b"\0")
        struct.pack_into("<Q", buf, sect + 32, text_off)          # addr
        struct.pack_into("<Q", buf, sect + 40, len(text_body))    # size
        struct.pack_into("<I", buf, sect + 48, text_off)          # offset
    else:
        struct.pack_into("<I", buf, off + 24, 0)          # vmaddr
        struct.pack_into("<I", buf, off + 28, total)      # vmsize
        struct.pack_into("<I", buf, off + 32, 0)          # fileoff
        struct.pack_into("<I", buf, off + 36, total)      # filesize
        struct.pack_into("<I", buf, off + 40, 7)          # maxprot
        struct.pack_into("<I", buf, off + 44, 5)          # initprot
        struct.pack_into("<I", buf, off + 48, 1)          # nsects
        struct.pack_into("<I", buf, off + 52, 0)          # flags
        sect = off + 56
        buf[sect:sect + 16] = b"__text".ljust(16, b"\0")
        buf[sect + 16:sect + 32] = b"__TEXT".ljust(16, b"\0")
        struct.pack_into("<I", buf, sect + 32, text_off)          # addr
        struct.pack_into("<I", buf, sect + 36, len(text_body))    # size
        struct.pack_into("<I", buf, sect + 40, text_off)          # offset

    buf[text_off:text_off + len(text_body)] = text_body
    return bytes(buf)


# ══════════════════════════════════════════════════════════════════════════
#  Готовые «бинарники с площадками»
# ══════════════════════════════════════════════════════════════════════════

# имена как в настоящем pclntab: ровно те, по которым ищет FAMILY
X64_NAMES = [
    b"google3/third_party/jetski/language_server/auth_client/authclient."
    b"(*PersonalAuthValidator).Validate",
    b"google3/third_party/jetski/cli/backend/backend."
    b"(*ServerBackend).handleAuthResult.func1",
]

ARM_NAMES = [
    b"google3/third_party/jetski/language_server/auth_client/authclient."
    b"checkEnterpriseOnboarding",
    b"google3/third_party/jetski/cli/backend/backend."
    b"(*ServerBackend).handleAuthResult.func1",
]

# Настоящий Go-бинарь всегда содержит тысячи функций, и патчер этим
# пользуется: nfunc <= 1000 считается признаком мусора вместо pclntab.
# Поэтому и синтетика обязана быть похожей — с тысячей с лишним записей.
PAD_TO = 1024               # сколько функций всего в тестовом бинарнике
FUNC_STRIDE = 64            # размер «тела» одной функции .text
S1_SLOT, S2_SLOT = 0, 1     # площадки живут в первых двух функциях
SITE_AT = 16                # смещение площадки внутри тела функции


def _fill_names(real_names):
    """Реальные имена + добивка до PAD_TO, чтобы пройти порог nfunc."""
    out = list(real_names)
    for i in range(len(out), PAD_TO):
        out.append(f"testmod.padding.{i}".encode())
    return out


def _entries():
    """entryoff всех функций: монотонно возрастающие, внутри .text."""
    return [i * FUNC_STRIDE for i in range(PAD_TO)]


def _text_with(s1, s2, pad_byte):
    """Собрать .text размером PAD_TO функций с двумя площадками."""
    total = FUNC_STRIDE * PAD_TO
    body = bytearray((pad_byte * (total // len(pad_byte) + 1))[:total])
    a = S1_SLOT * FUNC_STRIDE + SITE_AT
    body[a:a + len(s1)] = s1
    b = S2_SLOT * FUNC_STRIDE + SITE_AT
    body[b:b + len(s2)] = s2
    return bytes(body)


def text_x64(stock=True, nop_before_je=False):
    """.text на x64: площадки в первых двух функциях, остальное — nop.

    nop_before_je — вариант 1.6.6: в x64_s1 между cmp и je стоит `66 90`.
    """
    s1_stock = X64_S1N_STOCK if nop_before_je else X64_S1_STOCK
    s1_patched = X64_S1N_PATCHED if nop_before_je else X64_S1_PATCHED
    return _text_with(s1_stock if stock else s1_patched,
                      X64_S2_STOCK if stock else X64_S2_PATCHED,
                      b"\x90")


def text_arm(stock=True):
    """.text на ARM64: то же, с nop-заполнением (d503201f)."""
    return _text_with(ARM_A1_STOCK if stock else ARM_A1_PATCHED,
                      ARM_A2_STOCK if stock else ARM_A2_PATCHED,
                      b"\x1f\x20\x03\xd5")


def build_x64(fmt="elf", stock=True, with_symbols=True, pe32plus=True,
              nop_before_je=False):
    """Готовый x64-бинарник с pclntab и обеими площадками."""
    text = text_x64(stock, nop_before_je)
    if fmt == "elf":
        blob = elf(text)
    elif fmt == "pe":
        blob = pe(text, pe32plus=pe32plus)
    elif fmt == "macho":
        blob = macho(text, is64=True, cputype=0x01000007)
    else:
        raise ValueError(fmt)
    if not with_symbols:
        return blob
    return blob + pclntab(_fill_names(X64_NAMES), _entries())


def build_arm(fmt="elf", stock=True, with_symbols=True, is64=True):
    """Готовый ARM64-бинарник с pclntab и обеими площадками."""
    text = text_arm(stock)
    if fmt == "elf":
        blob = elf(text, ei_class=2, machine=0xB7)
    elif fmt == "macho":
        blob = macho(text, is64=is64, cputype=0x0100000C if is64 else 0x7)
    else:
        raise ValueError(fmt)
    if not with_symbols:
        return blob
    return blob + pclntab(_fill_names(ARM_NAMES), _entries(), min_lc=4)


def text_unified(stock=True):
    """.text как в agy 1.6.x: две старые площадки и шесть площадок unified."""
    total = FUNC_STRIDE * PAD_TO
    body = bytearray(b"\x90" * total)
    pairs = [(X64_S1_STOCK if stock else X64_S1_PATCHED, S1_SLOT),
             (X64_S2_STOCK if stock else X64_S2_PATCHED, S2_SLOT)]
    for slot, (_, raw, patched) in enumerate(UNIFIED, start=2):
        pairs.append((_h(raw if stock else patched), slot))
    for sig, slot in pairs:
        at = slot * FUNC_STRIDE + SITE_AT
        body[at:at + len(sig)] = sig
    return bytes(body)


def build_unified(fmt="elf", stock=True, with_symbols=True):
    """Бинарник agy 1.6.x: старые площадки плюс шесть площадок unified-входа."""
    text = text_unified(stock)
    if fmt == "elf":
        blob = elf(text)
    elif fmt == "pe":
        blob = pe(text)
    elif fmt == "macho":
        blob = macho(text, is64=True, cputype=0x01000007)
    else:
        raise ValueError(fmt)
    if not with_symbols:
        return blob
    return blob + pclntab(_fill_names(X64_NAMES + UNIFIED_NAMES), _entries())
