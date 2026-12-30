"""Тесты agpatch: разбор форматов, поиск площадок, патч/откат, sidecar.

Запуск:  python3 -m unittest discover -s tests -v
     или python3 tests/test_agpatch.py

Настоящий agy (272 МБ) здесь не нужен: все случаи строятся в памяти
функциями из tests/synth.py. Это те же самые проверки, что раньше делались
одноразовыми скриптами вручную, — теперь они зафиксированы.
"""
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import synth  # noqa: E402  (путь добавляется выше)

# agpatch.py — и скрипт, и модуль; грузим по пути, а не через import
_spec = importlib.util.spec_from_file_location(
    "agpatch", os.path.join(ROOT, "agpatch.py"))
ap = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ap)


def quiet(*_a, **_k):
    """Заглушка вместо печати: тестам важен результат, не отчёт."""


def rb(path):
    """Прочитать файл целиком, закрыв дескриптор.

    Без этого каждый такой вызов оставлял открытый файл: unittest печатал
    десятки ResourceWarning, и настоящие проблемы в выводе терялись.
    """
    with open(path, "rb") as f:
        return f.read()


def wb(path, data):
    with open(path, "wb") as f:
        f.write(data)


class Tmp(unittest.TestCase):
    """Общая основа: временный каталог на каждый тест."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="agpatch-test-")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data)
        return path


# ══════════════════════════════════════════════════════════════════════════
#  Определение архитектуры и формата
# ══════════════════════════════════════════════════════════════════════════

class TestDetectArch(unittest.TestCase):

    def test_elf_x64(self):
        self.assertEqual(ap.detect_arch(synth.build_x64("elf")), ("x64", "elf"))

    def test_elf_arm64(self):
        self.assertEqual(ap.detect_arch(synth.build_arm("elf")),
                         ("arm64", "elf"))

    def test_pe_x64(self):
        self.assertEqual(ap.detect_arch(synth.build_x64("pe")), ("x64", "pe"))

    def test_macho_x64(self):
        self.assertEqual(ap.detect_arch(synth.build_x64("macho")),
                         ("x64", "macho"))

    def test_macho_arm64(self):
        self.assertEqual(ap.detect_arch(synth.build_arm("macho")),
                         ("arm64", "macho"))

    def test_two_byte_mz_is_rejected_not_crashed(self):
        # Раньше это падало трейсбеком struct.error вместо понятной ошибки
        with self.assertRaises(ValueError) as ctx:
            ap.detect_arch(b"MZ")
        self.assertIn("обрезанный", str(ctx.exception))

    def test_random_bytes_rejected(self):
        with self.assertRaises(ValueError):
            ap.detect_arch(os.urandom(4096))

    def test_unknown_elf_machine(self):
        data = bytearray(synth.build_x64("elf"))
        struct.pack_into("<H", data, 18, 0x28)      # ARM 32-бит
        with self.assertRaises(ValueError) as ctx:
            ap.detect_arch(bytes(data))
        self.assertIn("архитектура", str(ctx.exception))

    def test_fat_macho_gets_actionable_hint(self):
        for magic in ap.FAT_MACHO_MAGIC:
            with self.assertRaises(ValueError) as ctx:
                ap.detect_arch(magic + b"\0" * 64)
            self.assertIn("lipo", str(ctx.exception))

    def test_truncated_macho(self):
        with self.assertRaises(ValueError):
            ap.detect_arch(b"\xcf\xfa\xed\xfe")


# ══════════════════════════════════════════════════════════════════════════
#  Разбор секции с кодом
# ══════════════════════════════════════════════════════════════════════════

class TestTextBounds(unittest.TestCase):

    def test_elf64_returns_file_offset_not_vaddr(self):
        data = synth.build_x64("elf")
        off, _addr, size = ap.text_bounds(data)
        self.assertEqual(data[off:off + 4], b"\x90" * 4)
        self.assertEqual(size, synth.FUNC_STRIDE * synth.PAD_TO)

    def test_elf32_is_parsed_with_32bit_layout(self):
        # До правки ELF32 разбирался по 64-битным смещениям и давал мусор
        data = synth.elf(b"\x90" * 512, ei_class=1)
        bounds = ap.text_bounds(data)
        self.assertIsNotNone(bounds)
        off, _addr, size = bounds
        self.assertEqual((off, size), (0x1000, 512))

    def test_elf_big_endian_rejected(self):
        data = bytearray(synth.build_x64("elf"))
        data[5] = 2                                  # EI_DATA = big-endian
        self.assertIsNone(ap.text_bounds(bytes(data)))

    def test_elf_truncated_rejected(self):
        self.assertIsNone(ap._elf_text(b"\x7fELF" + b"\0" * 10))

    def test_elf_zero_size_section_rejected(self):
        data = bytearray(synth.build_x64("elf"))
        # обнуляем sh_size у .text: код брать неоткуда
        shoff = struct.unpack_from("<Q", data, 0x28)[0]
        struct.pack_into("<Q", data, shoff + 64 + 0x20, 0)
        self.assertIsNone(ap.text_bounds(bytes(data)))

    def test_pe_uses_size_of_raw_data(self):
        # SizeOfRawData (0x10) больше VirtualSize (0x08) на выравнивание.
        # Читать VirtualSize значило бы обрезать секцию. Размер .text здесь
        # нарочно не кратен 512 — иначе оба поля совпали бы и тест был бы пуст.
        data = synth.pe(b"\x90" * 4095 + synth.X64_S1_STOCK, pe32plus=True)
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        optsz = struct.unpack_from("<H", data, pe + 20)[0]
        sect = pe + 24 + optsz
        virt = struct.unpack_from("<I", data, sect + 8)[0]
        raw = struct.unpack_from("<I", data, sect + 16)[0]
        self.assertGreater(raw, virt)                # иначе тест бессмыслен
        _off, _addr, size = ap.text_bounds(data)
        self.assertEqual(size, raw)
        self.assertNotEqual(size, virt)

    def test_pe_truncated_rejected(self):
        self.assertIsNone(ap._pe_text(b"MZ" + b"\0" * 100))

    def test_macho64_uses_section_not_segment(self):
        data = synth.build_x64("macho")
        off, _addr, size = ap.text_bounds(data)
        self.assertEqual(data[off:off + 4], b"\x90" * 4)
        self.assertEqual(size, synth.FUNC_STRIDE * synth.PAD_TO)

    def test_macho32_uses_32bit_section_fields(self):
        # 32-битная запись секции короче: addr/size по 4 байта, offset по 0x28.
        # Чтение 64-битной раскладкой давало правдоподобный, но чужой offset.
        data = synth.macho(b"\x90" * 64, is64=False, cputype=0x7)
        bounds = ap.text_bounds(data)
        self.assertIsNotNone(bounds)
        off, addr, size = bounds
        self.assertEqual(size, 64)
        self.assertEqual(data[off:off + 4], b"\x90" * 4)

    def test_macho_arm64(self):
        data = synth.build_arm("macho")
        bounds = ap.text_bounds(data)
        self.assertIsNotNone(bounds)
        self.assertEqual(bounds[2], synth.FUNC_STRIDE * synth.PAD_TO)


# ══════════════════════════════════════════════════════════════════════════
#  pclntab и поиск по именам функций
# ══════════════════════════════════════════════════════════════════════════

class TestGoSymbols(unittest.TestCase):

    def test_symbols_parsed(self):
        syms = ap.GoSymbols(synth.build_x64("elf"))
        self.assertTrue(syms.ok)
        self.assertEqual(syms.nfunc, synth.PAD_TO)

    def test_real_function_names_resolve(self):
        syms = ap.GoSymbols(synth.build_x64("elf"))
        self.assertTrue(syms.ok)
        self.assertIn("PersonalAuthValidator", syms.name(0))
        self.assertIn("handleAuthResult.func1", syms.name(1))

    def test_body_covers_the_site(self):
        data = synth.build_x64("elf")
        syms = ap.GoSymbols(data)
        start, size = syms.body(0)
        seg = data[start:start + size]
        self.assertIn(synth.X64_S1_STOCK, seg)

    def test_last_function_body_uses_end_of_text(self):
        # Раньше конец последней функции ограничивался +64 КБ от начала
        syms = ap.GoSymbols(synth.build_x64("elf"))
        start, size = syms.body(syms.nfunc - 1)
        _off, _addr, text_size = ap.text_bounds(synth.build_x64("elf"))
        self.assertEqual(size, synth.FUNC_STRIDE)

    def test_bad_index_returns_empty(self):
        syms = ap.GoSymbols(synth.build_x64("elf"))
        self.assertEqual(syms.name(-1), "")
        self.assertEqual(syms.name(syms.nfunc), "")
        self.assertEqual(syms.body(syms.nfunc), (0, 0))

    def test_huge_funcoff_does_not_crash(self):
        # Битый funcoff раньше давал трейсбек на 4 ГБ
        data = bytearray(synth.build_x64("elf"))
        idx = data.find(b"testmod.padding.2")      # область имён не трогаем
        self.assertGreater(idx, 0)
        syms = ap.GoSymbols(bytes(data))
        self.assertTrue(syms.ok)
        struct.pack_into("<I", data, syms.functab + 4, 0xFFFFFFFF)
        broken = ap.GoSymbols(bytes(data))
        self.assertEqual(broken.name(0), "")

    def test_nonzero_text_start_ignored_when_invalid(self):
        # Невалидный textStart не должен уводить базу (hdr_base отбрасывается),
        # но сама таблица остаётся пригодной с базой .text/moduledata.
        data = synth.build_x64("elf")
        tab_at = len(data) - len(synth.pclntab(
            synth._fill_names(synth.X64_NAMES), synth._entries()))
        for start in (0x4000, 0x100000):
            bad = bytearray(data)
            struct.pack_into("<Q", bad, tab_at + 0x18, start)
            syms = ap.GoSymbols(bytes(bad))
            self.assertTrue(syms.ok)
            self.assertIsNone(syms.hdr_base,
                              f"невалидный textStart=0x{start:X} не должен стать hdr_base")
            self.assertEqual(syms.base, syms.foff)

    def test_wrong_ptr_size_rejected(self):
        data = bytearray(synth.build_x64("elf"))
        tab_at = len(data) - len(synth.pclntab(
            synth._fill_names(synth.X64_NAMES), synth._entries()))
        data[tab_at + 7] = 4
        self.assertFalse(ap.GoSymbols(bytes(data)).ok)

    def test_functab_entry_beyond_text_rejected(self):
        # entryoff обязан попадать внутрь .text: значение за его концом значит,
        # что nfunc завышен и таблица прочитана не та
        data = bytearray(synth.build_x64("elf"))
        syms = ap.GoSymbols(bytes(data))
        struct.pack_into("<I", data, syms.functab, 0xFFFF0000)
        self.assertFalse(ap.GoSymbols(bytes(data)).ok)

    def test_garbage_has_no_symbols(self):
        self.assertFalse(ap.GoSymbols(os.urandom(4096)).ok)


# ══════════════════════════════════════════════════════════════════════════
#  Поиск площадок
# ══════════════════════════════════════════════════════════════════════════

class TestLocate(unittest.TestCase):

    def test_x64_finds_both_sites_by_symbol(self):
        data = synth.build_x64("elf")
        found = ap.scan(data, "x64", ap.GoSymbols(data))
        self.assertEqual([f.site.id for f in found], ["x64_s1", "x64_s2"])
        for f in found:
            self.assertEqual(len(f.stock), 1)
            self.assertEqual(len(f.patched), 0)
            self.assertIn("по символам", f.mode)

    def test_arm_finds_both_sites_by_symbol(self):
        data = synth.build_arm("elf")
        found = ap.scan(data, "arm64", ap.GoSymbols(data))
        self.assertEqual([f.site.id for f in found], ["arm64_a1", "arm64_a2"])
        for f in found:
            self.assertEqual(len(f.stock), 1)

    def test_falls_back_to_byte_patterns_without_symbols(self):
        # Без pclntab поиск обязан идти по длинным сигнатурам
        data = synth.build_x64("elf", with_symbols=False)
        syms = ap.GoSymbols(data)
        self.assertFalse(syms.ok)
        found = ap.scan(data, "x64", syms)
        for f in found:
            self.assertEqual(len(f.stock), 1)
            self.assertEqual(f.mode, "по шаблону")

    def test_pattern_fallback_reports_mode(self):
        data = synth.build_arm("elf", with_symbols=False)
        found = ap.scan(data, "arm64", ap.GoSymbols(data))
        for f in found:
            self.assertEqual(f.mode, "по шаблону")
            self.assertEqual(len(f.stock), 1)

    def test_patched_sites_are_recognised(self):
        data = synth.build_x64("elf", stock=False)
        found = ap.scan(data, "x64", ap.GoSymbols(data))
        for f in found:
            self.assertEqual(len(f.patched), 1)
            self.assertEqual(len(f.stock), 0)

    def test_x64_s1_variant_with_nop_before_je(self):
        # 1.6.6: между cmp и je компилятор вставил двухбайтный nop 66 90.
        data = synth.build_x64("elf", nop_before_je=True)
        found = ap.scan(data, "x64", ap.GoSymbols(data))
        s1 = [f for f in found if f.site.id == "x64_s1"][0]
        self.assertEqual(len(s1.stock), 1)
        self.assertEqual(len(s1.patched), 0)
        self.assertIn("по символам", s1.mode)

    def test_x64_s1_nop_variant_patch_and_restore(self):
        data = synth.build_x64("elf", nop_before_je=True)
        syms = ap.GoSymbols(data)
        site = ap.X64HasValidAuth()
        off = [f for f in ap.scan(data, "x64", syms)
               if f.site.id == "x64_s1"][0].offset
        new = site.patch(data, off)
        self.assertEqual(len(new), 8)
        patched = data[:off] + new + data[off + 8:]
        # пропатченная форма распознаётся как patched, а не как stock
        found = ap.scan(patched, "x64", ap.GoSymbols(patched))
        s1 = [f for f in found if f.site.id == "x64_s1"][0]
        self.assertEqual(len(s1.patched), 1)
        self.assertEqual(len(s1.stock), 0)
        # без sidecar цель je в длинной форме не восстановить — restore
        # честно отказывает, а не угадывает
        self.assertIsNone(site.restore(patched, off))

    def test_x64_s1_nop_variant_passes_meaning(self):
        data = synth.build_x64("elf", nop_before_je=True)
        syms = ap.GoSymbols(data)
        found = ap.scan(data, "x64", syms)
        rows = ap.selftest(data, syms, found)
        meaning = [r for r in rows if r[2] == "смысл площадок"][0]
        self.assertTrue(meaning[1], meaning[3])
        self.assertIn("2 проверено", meaning[3])

    def test_mode_keeps_symbol_attempt_when_pattern_also_fails(self):
        # Функция по символам найдена, но инструкция внутри изменилась,
        # и запасной шаблон тоже пуст: в отчёте должно остаться видно,
        # что символы уже проверяли — иначе причина ошибки неразличима.
        data = synth.build_x64("elf")
        idx = data.index(b"\x80\x78\x08\x00\x74")
        bad = data[:idx] + b"\x81\x78\x08\x00\x00\x00" + data[idx + 6:]
        found = ap.scan(bad, "x64", ap.GoSymbols(bad))
        s1 = [f for f in found if f.site.id == "x64_s1"][0]
        self.assertIn("по символам", s1.mode)
        self.assertIn("шаблону пусто", s1.mode)


# ══════════════════════════════════════════════════════════════════════════
#  Патч и откат
# ══════════════════════════════════════════════════════════════════════════

class TestPatchRestore(Tmp):

    def _roundtrip(self, data, arch):
        path = self.write("agy", data)
        before = hashlib.sha256(data).hexdigest()

        found = ap.scan(data, arch, ap.GoSymbols(data))
        self.assertEqual(ap.apply_patch(path, data, arch, found, quiet, False), 0)
        patched = rb(path)
        self.assertNotEqual(hashlib.sha256(patched).hexdigest(), before)
        self.assertTrue(os.path.exists(ap.sidecar_path(path)))

        found2 = ap.scan(patched, arch, ap.GoSymbols(patched))
        self.assertEqual(ap.undo_patch(path, patched, arch, found2, quiet), 0)
        after = hashlib.sha256(rb(path)).hexdigest()
        self.assertEqual(after, before, "откат обязан вернуть файл байт в байт")

    def test_x64_elf(self):
        self._roundtrip(synth.build_x64("elf"), "x64")

    def test_x64_pe(self):
        self._roundtrip(synth.build_x64("pe"), "x64")

    def test_x64_macho(self):
        self._roundtrip(synth.build_x64("macho"), "x64")

    def test_arm64_elf(self):
        self._roundtrip(synth.build_arm("elf"), "arm64")

    def test_arm64_macho(self):
        self._roundtrip(synth.build_arm("macho"), "arm64")

    def test_patch_is_idempotent(self):
        data = synth.build_x64("elf")
        path = self.write("agy", data)
        found = ap.scan(data, "x64", ap.GoSymbols(data))
        ap.apply_patch(path, data, "x64", found, quiet, False)
        once = rb(path)

        found2 = ap.scan(once, "x64", ap.GoSymbols(once))
        self.assertEqual(ap.apply_patch(path, once, "x64", found2, quiet, False), 0)
        self.assertEqual(rb(path), once)

    def test_check_mode_does_not_touch_file(self):
        data = synth.build_x64("elf")
        path = self.write("agy", data)
        found = ap.scan(data, "x64", ap.GoSymbols(data))
        ap.apply_patch(path, data, "x64", found, quiet, True)
        self.assertEqual(rb(path), data)
        self.assertFalse(os.path.exists(ap.sidecar_path(path)))

    def test_registers_are_preserved_per_site(self):
        # Патч не должен зависеть от конкретного регистра: подменяем rax на rbx
        # и убеждаемся, что и патч, и откат говорят про rbx, а не про rax.
        data = bytearray(synth.build_x64("elf", with_symbols=False))
        idx = data.find(synth.X64_S1_STOCK)
        site_at = idx + synth.X64_S1_INNER
        self.assertEqual(data[site_at:site_at + 2], b"\x80\x78")   # [rax+8]
        data[site_at + 1] = 0x78 | 0x03                            # [rbx+8]
        data = bytes(data)

        s1 = ap.X64HasValidAuth()
        patched = s1.patch(data, site_at)
        self.assertEqual(patched[1], 0x40 | 0x03, "патч должен адресовать rbx")

        # откат вычисляет исходные байты из патченых, зная цель jne
        restored = s1.restore(data[:site_at] + patched, site_at)
        self.assertEqual(restored, data[site_at:site_at + 6])

    def test_missing_sites_leave_file_untouched(self):
        # Ни одной площадки — файл не должен измениться
        data = synth.build_x64("elf", with_symbols=False)
        broken = bytearray(data)
        idx = broken.find(synth.X64_S1_STOCK)
        # стираем саму площадку: её не найдёт ни длинная сигнатура, ни inner
        broken[idx + synth.X64_S1_INNER:
               idx + synth.X64_S1_INNER + 6] = b"\x90" * 6
        broken = bytes(broken)
        path = self.write("agy", broken)
        found = ap.scan(broken, "x64", ap.GoSymbols(broken))
        self.assertTrue(any(f.total != 1 for f in found))


# ══════════════════════════════════════════════════════════════════════════
#  Sidecar
# ══════════════════════════════════════════════════════════════════════════

class TestSidecar(Tmp):

    def _patched(self):
        data = synth.build_x64("elf")
        path = self.write("agy", data)
        found = ap.scan(data, "x64", ap.GoSymbols(data))
        ap.apply_patch(path, data, "x64", found, quiet, False)
        return path, rb(path)

    def _reject(self, mutate):
        """Записать испорченный sidecar и проверить, что он отвергнут."""
        path, data = self._patched()
        record = json.loads(rb(ap.sidecar_path(path)))
        mutate(record)
        with open(ap.sidecar_path(path), "w") as f:
            json.dump(record, f)
        self.assertIsNone(ap.read_sidecar(path))

    def test_valid_sidecar_is_accepted(self):
        path, _data = self._patched()
        self.assertIsNotNone(ap.read_sidecar(path))

    def test_duplicate_offset_rejected(self):
        def m(r):
            r["sites"].append(dict(r["sites"][0]))
        self._reject(m)

    def test_mismatched_lengths_rejected(self):
        def m(r):
            r["sites"][0]["original"] = "80"
        self._reject(m)

    def test_non_hex_rejected(self):
        def m(r):
            r["sites"][0]["original"] = "zz"
        self._reject(m)

    def test_string_offset_rejected(self):
        def m(r):
            r["sites"][0]["offset"] = "0x1000"
        self._reject(m)

    def test_negative_offset_rejected(self):
        def m(r):
            r["sites"][0]["offset"] = -8
        self._reject(m)

    def test_bool_offset_rejected(self):
        def m(r):
            r["sites"][0]["offset"] = True
        self._reject(m)

    def test_sites_not_a_list_rejected(self):
        def m(r):
            r["sites"] = {"a": 1}
        self._reject(m)

    def test_broken_json_rejected(self):
        path, _ = self._patched()
        with open(ap.sidecar_path(path), "w") as f:
            f.write("{not json")
        self.assertIsNone(ap.read_sidecar(path))

    def test_stale_sidecar_is_not_trusted(self):
        # Файл заменили обновлением agy, sidecar остался старый
        path, _ = self._patched()
        newer = rb(path) + b"\0" * 64      # как новая версия agy
        self.write("agy", newer)
        data = rb(path)
        record = ap.read_sidecar(path)
        self.assertFalse(ap.sidecar_matches(record, data, quiet))

    def test_pending_sidecar_with_matching_bytes_is_trusted(self):
        # Прерванный патч: pending остался, но байты в файле на месте
        path, data = self._patched()
        record = json.loads(rb(ap.sidecar_path(path)))
        record["pending"] = True
        del record["sha256_after"]
        self.assertTrue(ap.sidecar_matches(record, data, quiet))

    def test_pending_sidecar_with_wrong_bytes_is_rejected(self):
        # pending, а файл не пропатчен — доверять нельзя
        path, _ = self._patched()
        record = json.loads(rb(ap.sidecar_path(path)))
        record["pending"] = True
        del record["sha256_after"]
        clean = synth.build_x64("elf")
        self.assertFalse(ap.sidecar_matches(record, clean, quiet))

    def test_sidecar_without_hash_rejected(self):
        path, data = self._patched()
        record = json.loads(rb(ap.sidecar_path(path)))
        del record["sha256_after"]
        self.assertFalse(ap.sidecar_matches(record, data, quiet))

    def test_partial_restore_keeps_sidecar(self):
        # На ARM64 исходные байты вычислением не восстановить — sidecar
        # обязан остаться, иначе площадка станет неоткатываемой навсегда
        data = synth.build_arm("elf")
        path = self.write("agy", data)
        found = ap.scan(data, "arm64", ap.GoSymbols(data))
        ap.apply_patch(path, data, "arm64", found, quiet, False)
        patched = rb(path)

        record = json.loads(rb(ap.sidecar_path(path)))
        ap.keep_sidecar_for_rest(path, record, ["arm64_a1"])
        kept = ap.read_sidecar(path)
        self.assertIsNotNone(kept)
        self.assertEqual([e["id"] for e in kept["sites"]], ["arm64_a2"])
        self.assertTrue(kept.get("partial"))

    def test_carry_over_preserves_arm_site(self):
        # Повторный патч после откатa одной площадки не должен терять запись
        data = synth.build_arm("elf")
        path = self.write("agy", data)
        found = ap.scan(data, "arm64", ap.GoSymbols(data))
        ap.apply_patch(path, data, "arm64", found, quiet, False)
        first = json.loads(rb(ap.sidecar_path(path)))
        self.assertEqual(len(first["sites"]), 2)

        # патчим ещё раз: обе уже пропатчены, записи должны сохраниться
        patched = rb(path)
        found2 = ap.scan(patched, "arm64", ap.GoSymbols(patched))
        ap.apply_patch(path, patched, "arm64", found2, quiet, False)
        second = json.loads(rb(ap.sidecar_path(path)))
        self.assertEqual(len(second["sites"]), 2)
        self.assertEqual(second["sha256_before"], first["sha256_before"])


# ══════════════════════════════════════════════════════════════════════════
#  Конкурентный доступ
# ══════════════════════════════════════════════════════════════════════════


class TestUnifiedSites(Tmp):
    """Площадки unified-входа (agy 1.6.x): найдены, патчатся, откатываются.

    Шесть площадок появились в 1.6 вместе с выбором плана. Они помечены
    optional: в 1.5.x этих функций нет, и старый бинарник обязан патчиться
    как раньше, без «сигнатура не найдена».
    """

    UNIFIED_IDS = ["x64_u1", "x64_u2", "x64_u3",
                   "x64_u4", "x64_u5", "x64_u6"]

    def test_all_unified_sites_found_by_symbol(self):
        data = synth.build_unified("elf")
        found = ap.scan(data, "x64", ap.GoSymbols(data))
        ids = [f.site.id for f in found]
        self.assertEqual(ids, ["x64_s1", "x64_s2"] + self.UNIFIED_IDS)
        for f in found:
            self.assertEqual(len(f.stock), 1, f.site.id)
            self.assertEqual(len(f.patched), 0, f.site.id)

    def test_unified_sites_found_without_symbols(self):
        # Без pclntab остаются только длинные сигнатуры. У этих площадок их
        # нет (они ищутся лишь по именам функций), поэтому в режиме «по
        # шаблону» они не находятся — и не должны считаться ошибкой.
        data = synth.build_unified("elf", with_symbols=False)
        syms = ap.GoSymbols(data)
        self.assertFalse(syms.ok)
        ids = [f.site.id for f in ap.scan(data, "x64", syms)]
        self.assertEqual(ids, ["x64_s1", "x64_s2"])

    def test_optional_sites_absent_in_old_version(self):
        # 1.5.x: старые площадки на месте, unified-функций нет. scan() обязан
        # вернуть ровно две записи, иначе _run объявит «площадки не найдены»
        # и откажется патчить рабочий старый бинарник.
        data = synth.build_x64("elf")
        ids = [f.site.id for f in ap.scan(data, "x64", ap.GoSymbols(data))]
        self.assertEqual(ids, ["x64_s1", "x64_s2"])

    def test_required_site_missing_is_still_reported(self):
        # Необязательность не должна протечь на обязательные площадки:
        # сломанная s2 по-прежнему означает «не найдена», а не «нет версии».
        data = bytearray(synth.build_x64("elf"))
        idx = data.find(synth.X64_S2_STOCK)
        data[idx + synth.X64_S2_INNER] ^= 0xFF
        found = ap.scan(bytes(data), "x64", ap.GoSymbols(bytes(data)))
        s2 = [f for f in found if f.site.id == "x64_s2"][0]
        self.assertEqual(s2.total, 0)
        self.assertFalse(s2.site.optional)

    def test_roundtrip_elf(self):
        self._roundtrip(synth.build_unified("elf"))

    def test_roundtrip_pe(self):
        self._roundtrip(synth.build_unified("pe"))

    def test_roundtrip_macho(self):
        self._roundtrip(synth.build_unified("macho"))

    def _roundtrip(self, data):
        path = self.write("agy", data)
        before = hashlib.sha256(data).hexdigest()
        found = ap.scan(data, "x64", ap.GoSymbols(data))
        self.assertEqual(ap.apply_patch(path, data, "x64", found, quiet, False), 0)
        patched = rb(path)
        self.assertNotEqual(hashlib.sha256(patched).hexdigest(), before)

        # каждая площадка должна реально измениться и опознаться как патченная
        found2 = ap.scan(patched, "x64", ap.GoSymbols(patched))
        for f in found2:
            self.assertEqual(len(f.patched), 1, f.site.id)
            self.assertEqual(len(f.stock), 0, f.site.id)

        self.assertEqual(ap.undo_patch(path, patched, "x64", found2, quiet), 0)
        self.assertEqual(hashlib.sha256(rb(path)).hexdigest(), before,
                         "откат обязан вернуть файл байт в байт")

    def test_patch_bytes_match_design(self):
        # Патч обязан быть именно тем, что задумано: иначе «работает» может
        # означать случайные байты, которые просто не ломают разбор.
        data = synth.build_unified("elf")
        path = self.write("agy", data)
        found = ap.scan(data, "x64", ap.GoSymbols(data))
        ap.apply_patch(path, data, "x64", found, quiet, False)
        patched = rb(path)
        for f in found:
            off = f.offset
            self.assertEqual(patched[off:off + f.site.length],
                             f.site.patch(data, off), f.site.id)

    def test_restore_is_computed_when_sidecar_missing(self):
        # Откат без sidecar идёт вычислением: restore() каждой площадки
        # обязан вернуть ровно исходные байты.
        data = synth.build_unified("elf")
        for f in ap.scan(data, "x64", ap.GoSymbols(data)):
            off = f.offset
            patched = f.site.patch(data, off)
            restored = f.site.restore(data[:off] + patched, off)
            self.assertEqual(restored, data[off:off + len(patched)], f.site.id)


class TestUnifiedSitesOnRealBytes(unittest.TestCase):
    """Сверка сигнатур с байтами реального agy 1.6.4.

    Здесь нет самого бинарника (272 МБ), поэтому проверяется то, что можно:
    строки площадок из synth совпадают с тем, что записано в
    `agpatch.py`, а сами образцы различимы между собой. Если кто-то поправит
    байты в одном месте и забудет в другом — тест это поймает.
    """

    def test_synth_bytes_match_site_patterns(self):
        sites = {s.id: s for s in ap.SITES["x64"] if s.optional}
        self.assertEqual(sorted(sites), sorted(
            ["x64_u1", "x64_u2", "x64_u3", "x64_u4", "x64_u5", "x64_u6"]))
        for sid, site in sites.items():
            raw = synth.UNIFIED[int(sid[-1]) - 1][1]
            self.assertIsNotNone(site.inner.search(synth._h(raw)),
                                 f"{sid}: стоковая сигнатура не совпала")
            patched = site.patch(synth._h(raw), 0)
            self.assertEqual(len(patched), site.length, sid)


class TestOldPython(unittest.TestCase):
    """Патчер обещает Python 3.6+: проверяем, что нет API новее.

    `bytes.hex(sep)` появился в 3.8 и `subprocess.run(capture_output=...)`
    в 3.7. Ловились уже дважды: тесты проходили на 3.14, а сам патч на 3.6
    падал TypeError. Тест держит границу.
    """

    def test_hexsp_matches_bytes_hex(self):
        # data.hex(" ") сам требует 3.8, поэтому эталон собираем вручную:
        # тест обязан исполняться на той версии, которую защищает
        data = bytes(range(16))
        want = " ".join("%02x" % b for b in data)
        self.assertEqual(ap.hexsp(data), want)

    def test_no_capture_output_in_source(self):
        src = rb(ap.__file__).decode("utf-8")
        code = "\n".join(l.split("#")[0] for l in src.splitlines())
        self.assertNotIn("capture_output=", code,
                         "capture_output требует Python 3.7+, есть _spawn()")

    def test_no_bytes_hex_separator(self):
        # Ищем именно ВЫЗОВЫ .hex(...) с аргументом, а не упоминания
        # в докстрингах: разбор через AST, иначе тест ловит сам себя.
        tree = __import__("ast").parse(rb(ap.__file__).decode("utf-8"))
        for node in __import__("ast").walk(tree):
            if (isinstance(node, __import__("ast").Call)
                    and isinstance(node.func, __import__("ast").Attribute)
                    and node.func.attr == "hex" and node.args):
                self.fail(f"bytes.hex(sep) требует Python 3.8+, строка {node.lineno}")


class TestSubprocessWrappers(unittest.TestCase):
    """Ловит несовпадение ключевых слов в _spawn и ветках автозапуска.

    Реальный баг: замена text=True -> universal_newlines=True задела и вызовы
    _spawn(text=True), из-за чего --status падал с TypeError на живой машине,
    хотя тесты были зелёными. Тесты не заходили в эти ветки.
    """

    def test_spawn_accepts_text(self):
        r = ap._spawn([sys.executable, "-c", "print(1)"], text=True, timeout=30)
        self.assertEqual(r.stdout.strip(), "1")

    def test_autostart_state_does_not_raise(self):
        # на любой ОС должно вернуть строку, а не упасть с TypeError
        self.assertIn(ap.autostart_state(),
                      ("включён (systemd)", "выключен", "включён (launchd)",
                       "включён (schtasks)", "неизвестно"))

    def test_status_line_does_not_raise(self):
        data = synth.build_x64("elf")
        path = os.path.join(tempfile.mkdtemp(), "agy")
        wb(path, data)
        arch, _fmt = ap.detect_arch(data)
        found = ap.scan(data, arch, ap.GoSymbols(data))
        self.assertIsInstance(ap.status_line(path, data, arch, found,
                                             ap.GoSymbols(data)), str)


class TestConcurrency(Tmp):

    def test_parallel_runs_leave_consistent_state(self):
        data = synth.build_x64("elf")
        path = self.write("agy", data)
        cmd = [sys.executable, os.path.join(ROOT, "agpatch.py"), path, "--quiet"]

        procs = [subprocess.Popen(cmd, stderr=subprocess.DEVNULL)
                 for _ in range(4)]
        codes = [p.wait(timeout=120) for p in procs]
        self.assertEqual(codes, [0] * 4)

        patched = rb(path)
        record = ap.read_sidecar(path)
        self.assertIsNotNone(record)
        self.assertEqual(ap.sha256(patched), record["sha256_after"])

        leftovers = [n for n in os.listdir(self.dir) if ".agpatch." in n
                     and n.endswith(".tmp")]
        self.assertEqual(leftovers, [], "временные файлы не должны оставаться")


# ══════════════════════════════════════════════════════════════════════════
#  Командная строка
# ══════════════════════════════════════════════════════════════════════════

class TestCli(Tmp):

    def _run(self, *args):
        # encoding задан явно: на Windows universal_newlines=True берёт cp1252 и падает на
        # кириллице в выводе, хотя сама программа работает
        # stdout/stderr явно, а не capture_output: он появился в 3.7,
        # а тесты гоняются и на 3.6 (см. TestOldPython)
        return subprocess.run(
            [sys.executable, os.path.join(ROOT, "agpatch.py"), *args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, encoding="utf-8", errors="replace")

    def test_check_on_stock_exits_zero(self):
        path = self.write("agy", synth.build_x64("elf"))
        self.assertEqual(self._run(path, "--check").returncode, 0)

    def test_non_binary_exits_one(self):
        path = self.write("junk", os.urandom(4096))
        self.assertEqual(self._run(path, "--check").returncode, 1)

    def test_missing_file_exits_one(self):
        r = self._run(os.path.join(self.dir, "nope"), "--check")
        self.assertEqual(r.returncode, 1)

    def test_missing_site_exits_one_and_keeps_file(self):
        data = synth.build_x64("elf", with_symbols=False)
        broken = bytearray(data)
        idx = broken.find(synth.X64_S1_STOCK)
        broken[idx:idx + 6] = b"\x90" * 6
        broken = bytes(broken)
        path = self.write("agy", broken)
        r = self._run(path, "--check", "--no-notify")
        self.assertEqual(r.returncode, 1)
        self.assertIn("не найдены", r.stderr)
        self.assertEqual(rb(path), broken)

    def test_kyrillic_output_survives_a_cp1252_console(self):
        # Windows по умолчанию отдаёт cp1252, и print с кириллицей падал
        # с UnicodeEncodeError ещё до начала работы.
        path = self.write("agy", synth.build_x64("elf"))
        env = dict(os.environ, PYTHONIOENCODING="cp1252")
        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "agpatch.py"), path, "--check"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, encoding="utf-8", errors="replace",
            env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("UnicodeEncodeError", r.stderr)

    def test_status_reports_patched(self):
        data = synth.build_x64("elf")
        path = self.write("agy", data)
        self.assertEqual(self._run(path, "--quiet").returncode, 0)
        r = self._run(path, "--status")
        self.assertEqual(r.returncode, 0)
        self.assertIn("патч на месте", r.stdout)



# ══════════════════════════════════════════════════════════════════════════
#  Antigravity IDE: гейт в JavaScript, а не в Go-бинарнике
# ══════════════════════════════════════════════════════════════════════════
# Байты для этих тестов скопированы из настоящего main.js IDE 2.9.0
# (13 МБ, площадка @0xBF13CB) — синтетика воспроизводит окружение вокруг
# проверки, а не выдумывает его.

IDE_BEFORE = (
    'this._authActor.send({type:t.isGcpTos?"GCP_SIGN_IN":"SIGN_IN"}),'
    'this._cloudCodeMainService.resetIsTierGCPTos(),'
    'this._productService.isGoogleInternal){try{await this._cloudCodeMainService'
    '.loadCodeAssist(t)').encode("utf-8")

IDE_TAIL = (
    '}else{const g=this._windowsMainService.getFocusedWindow();'
    'this._authActor.send({type:"SHOW_PROJECT_PICKER"})}'
).encode("utf-8")


def ide_main_js(gate=None):
    """main.js в миниатюре: тот же вызов, та же проверка, тот же else."""
    if gate is None:
        gate = b'this._productService.isGoogleInternal'
    return (IDE_BEFORE + gate + IDE_TAIL)


class TestIdeState(unittest.TestCase):

    def test_stock(self):
        self.assertEqual(ap.ide_state(ide_main_js()), "stock")

    def test_patched(self):
        d = ide_main_js().replace(b"this._productService.isGoogleInternal",
                                 b"true", 1)
        self.assertEqual(ap.ide_state(d), "patched")

    def test_unknown_when_gate_absent(self):
        self.assertEqual(ap.ide_state(b"var x=1;"), "unknown")

    def test_ambiguous_when_both(self):
        d = ide_main_js()
        d = d + ide_main_js()
        d = d.replace(b"this._productService.isGoogleInternal", b"true", 1)
        self.assertEqual(ap.ide_state(d), "ambiguous")

    def test_other_internal_fields_match(self):
        """Имя поля минифицируется — площадка не должна зависеть от него."""
        for name in (b"this._a.isGoogleInternal",
                     b"this._environmentMainService.isGoogleInternal",
                     b"this.$x1.isGoogleInternal"):
            self.assertEqual(ap.ide_state(ide_main_js(name)), "stock")


class TestIdePatchRestore(Tmp):

    def test_patch_then_restore_is_byte_exact(self):
        original = ide_main_js()
        path = self.write("main.js", original)
        self.assertEqual(ap.ide_apply(path, original, quiet), 0)
        with open(path, "rb") as f:
            patched = f.read()
        self.assertEqual(ap.ide_state(patched), "patched")
        self.assertEqual(len(patched), len(original) - len(
            b"this._productService.isGoogleInternal") + len(b"true"))
        self.assertEqual(ap.ide_restore(path, patched, quiet), 0)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), original)

    def test_patch_is_idempotent(self):
        d = ide_main_js()
        path = self.write("main.js", d)
        self.assertEqual(ap.ide_apply(path, d, quiet), 0)
        with open(path, "rb") as f:
            once = f.read()
        self.assertEqual(ap.ide_apply(path, once, quiet), 0)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), once)

    def test_restore_without_sidecar_refuses(self):
        """Без записи исходного текста откат невозможен — и не должен врать."""
        d = ide_main_js()
        path = self.write("main.js", d)
        ap.ide_apply(path, d, quiet)
        os.unlink(ap.ide_sidecar_path(path))
        with open(path, "rb") as f:
            patched = f.read()
        self.assertEqual(ap.ide_restore(path, patched, quiet), 1)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), patched)   # файл не тронут

    def test_restore_on_stock_says_nothing_to_do(self):
        d = ide_main_js()
        path = self.write("main.js", d)
        self.assertEqual(ap.ide_restore(path, d, quiet), 0)

    def test_signature_missing_leaves_file_untouched(self):
        d = b"var x = 1;\n"
        path = self.write("main.js", d)
        self.assertEqual(ap.ide_apply(path, d, quiet), 1)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), d)

    def test_ambiguous_refuses(self):
        d = ide_main_js() + ide_main_js()
        d = d.replace(b"this._productService.isGoogleInternal", b"true", 1)
        path = self.write("main.js", d)
        self.assertEqual(ap.ide_apply(path, d, quiet), 1)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), d)

    def test_sidecar_records_original_and_hashes(self):
        d = ide_main_js()
        path = self.write("main.js", d)
        ap.ide_apply(path, d, quiet)
        rec = ap.ide_sidecar_read(path)
        self.assertIsNotNone(rec)
        self.assertIn("isGoogleInternal", rec["original"])
        self.assertEqual(rec["sha256_before"],
                         hashlib.sha256(d).hexdigest())

    def test_broken_sidecar_is_ignored(self):
        d = ide_main_js()
        path = self.write("main.js", d)
        ap.ide_apply(path, d, quiet)
        with open(ap.ide_sidecar_path(path), "w", encoding="utf-8") as f:
            f.write("{не json")
        self.assertIsNone(ap.ide_sidecar_read(path))


class TestIdeAutodetect(Tmp):

    def test_finds_main_js_in_opt_layout(self):
        """Установка .deb/.rpm: /opt/<что-то ntigravity>/resources/app/out."""
        root = os.path.join(self.dir, "opt")
        out = os.path.join(root, "antigravity-ide", "resources", "app", "out")
        os.makedirs(out)
        target = os.path.join(out, "main.js")
        with open(target, "wb") as f:
            f.write(ide_main_js())
        real = ap.ide_autodetect.__globals__["os"]
        saved = real.listdir
        real.listdir = lambda p: (os.listdir(p) if p == "/opt"
                                  else saved(p))
        try:
            found = ap.ide_autodetect.__globals__["ide_autodetect"](
                target)
        finally:
            real.listdir = saved
        self.assertEqual(found, target)

    def test_returns_none_when_absent(self):
        real_os = ap.ide_autodetect.__globals__["os"]
        saved_isfile = real_os.path.isfile
        saved_listdir = real_os.listdir
        real_os.path.isfile = lambda _p: False
        real_os.listdir = lambda _p: []
        try:
            self.assertIsNone(ap.ide_autodetect("/nonexistent/main.js"))
        finally:
            real_os.path.isfile = saved_isfile
            real_os.listdir = saved_listdir


class TestIdeCli(Tmp):

    def _run(self, *args):
        return subprocess.run([sys.executable, os.path.join(ROOT, "agpatch.py")]
                              + list(args), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, universal_newlines=True,
                              encoding="utf-8", errors="replace")

    def test_check_reports_state(self):
        path = self.write("main.js", ide_main_js())
        r = self._run("--ide", "--check", path)
        self.assertEqual(r.returncode, 0)
        self.assertIn("stock", r.stdout)

    def test_patch_via_cli(self):
        path = self.write("main.js", ide_main_js())
        r = self._run("--ide", path)
        self.assertEqual(r.returncode, 0)
        self.assertIn("isGoogleInternal", r.stdout)
        r = self._run("--ide", "--check", path)
        self.assertIn("patched", r.stdout)

    def test_restore_via_cli(self):
        original = ide_main_js()
        path = self.write("main.js", original)
        self._run("--ide", path)
        r = self._run("--ide", "--restore", path)
        self.assertEqual(r.returncode, 0)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), original)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestIdeAllMode(Tmp):

    def _run(self, *args):
        return subprocess.run([sys.executable, os.path.join(ROOT, "agpatch.py")]
                              + list(args), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, universal_newlines=True,
                              encoding="utf-8", errors="replace")

    def test_all_rejects_explicit_path(self):
        """--all и путь вместе бессмысленны: продуктов два."""
        path = self.write("main.js", ide_main_js())
        r = self._run("--all", path)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--all", r.stderr)

    def test_all_patches_cli_and_skips_absent_ide(self):
        """IDE нет — это не ошибка для --all, код должен быть 0.

        Тест герметичен: agy кладётся туда, куда смотрит autodetect на
        текущей платформе. На Windows это %LOCALAPPDATA%\\Programs\\antigravity-cli,
        а не ~/.local/bin — иначе проверка падала бы не по делу.
        """
        home = os.path.join(self.dir, "home")
        if os.name == "nt":
            local = os.path.join(self.dir, "localappdata")
            bindir = os.path.join(local, "Programs", "antigravity-cli")
            os.makedirs(bindir)
            name = "agy.exe"
        else:
            bindir = os.path.join(home, ".local", "bin")
            os.makedirs(bindir)
            name = "agy"
            local = ""
        agy = os.path.join(bindir, name)
        with open(agy, "wb") as f:
            f.write(synth.build_x64("elf"))
        os.chmod(agy, 0o755)
        # expanduser("~") на Windows читает USERPROFILE, а не HOME
        env = dict(os.environ, HOME=home, USERPROFILE=home, PATH=os.defpath)
        if local:
            env["LOCALAPPDATA"] = local
        env.pop("XDG_CONFIG_HOME", None)
        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "agpatch.py"), "--all"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, encoding="utf-8", errors="replace",
            env=env, cwd=self.dir)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("готово", r.stdout.lower())
        # проверяем результат по факту, а не по тексту отчёта
        with open(agy, "rb") as f:
            data = f.read()
        found = ap.scan(data, "x64", ap.GoSymbols(data))
        self.assertEqual([len(f.patched) for f in found], [1, 1])
        # и после патча повторный запуск не ломается
        r2 = subprocess.run(
            [sys.executable, os.path.join(ROOT, "agpatch.py"), "--all"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, encoding="utf-8", errors="replace",
            env=env, cwd=self.dir)
        self.assertEqual(r2.returncode, 0, r2.stderr)

    def test_patches_all_found_agy_binaries(self):
        """Если в системе несколько agy (например, ~/.local/bin и ~/.gemini/bin), патчатся оба."""
        home = os.path.join(self.dir, "home")
        if os.name == "nt":
            local = os.path.join(self.dir, "localappdata")
            dir1 = os.path.join(local, "Programs", "antigravity-cli")
            name = "agy.exe"
        else:
            dir1 = os.path.join(home, ".local", "bin")
            name = "agy"
            local = ""
        dir2 = os.path.join(home, ".gemini", "bin")
        os.makedirs(dir1)
        os.makedirs(dir2)
        agy1 = os.path.join(dir1, name)
        agy2 = os.path.join(dir2, name)
        for p in (agy1, agy2):
            with open(p, "wb") as f:
                f.write(synth.build_x64("elf"))
            os.chmod(p, 0o755)
        env = dict(os.environ, HOME=home, USERPROFILE=home, PATH=os.defpath)
        if local:
            env["LOCALAPPDATA"] = local
        env.pop("XDG_CONFIG_HOME", None)

        rp = subprocess.run(
            [sys.executable, os.path.join(ROOT, "agpatch.py"), "--print-paths"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, encoding="utf-8", errors="replace",
            env=env, cwd=self.dir)
        self.assertEqual(rp.returncode, 0, rp.stderr)
        listed = [os.path.realpath(line) for line in rp.stdout.strip().splitlines() if line]
        self.assertEqual(listed, [os.path.realpath(agy1), os.path.realpath(agy2)])

        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "agpatch.py")],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, encoding="utf-8", errors="replace",
            env=env, cwd=self.dir)
        self.assertEqual(r.returncode, 0, r.stderr)
        for p in (agy1, agy2):
            with open(p, "rb") as f:
                data = f.read()
            found = ap.scan(data, "x64", ap.GoSymbols(data))
            self.assertEqual([len(x.patched) for x in found], [1, 1])

        rr = subprocess.run(
            [sys.executable, os.path.join(ROOT, "agpatch.py"), "--restore"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, encoding="utf-8", errors="replace",
            env=env, cwd=self.dir)
        self.assertEqual(rr.returncode, 0, rr.stderr)
        for p in (agy1, agy2):
            with open(p, "rb") as f:
                data = f.read()
            found = ap.scan(data, "x64", ap.GoSymbols(data))
            self.assertEqual([len(x.stock) for x in found], [1, 1])

    def test_ls_detect_patches_and_restores_even_with_single_site(self):
        """language_server может содержать только s1 (без handleAuthResult) — патч и откат работают."""
        home = os.path.join(self.dir, "home")
        ext_bin = os.path.join(
            home, ".vscode", "extensions", "google.google-antigravity-1.0.0", "bin")
        os.makedirs(ext_bin)
        ls_bin = os.path.join(ext_bin, "language_server_linux_x64")
        with open(ls_bin, "wb") as f:
            f.write(synth.elf(synth.X64_S1_STOCK))
        os.chmod(ls_bin, 0o755)
        # Небинарный файл с тем же префиксом должен игнорироваться
        with open(os.path.join(ext_bin, "language_server.json"), "w") as f:
            f.write("{}")

        env = dict(os.environ, HOME=home, USERPROFILE=home, PATH=os.defpath)
        env.pop("XDG_CONFIG_HOME", None)

        rp = subprocess.run(
            [sys.executable, os.path.join(ROOT, "agpatch.py"), "--print-ls-path"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, encoding="utf-8", errors="replace",
            env=env, cwd=self.dir)
        self.assertEqual(rp.returncode, 0, rp.stderr)
        self.assertEqual(
            [os.path.realpath(x) for x in rp.stdout.strip().splitlines() if x],
            [os.path.realpath(ls_bin)],
        )

        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "agpatch.py"), "--ls"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, encoding="utf-8", errors="replace",
            env=env, cwd=self.dir)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(ls_bin, "rb") as f:
            data = f.read()
        found = ap.scan(data, "x64", ap.GoSymbols(data))
        self.assertEqual([len(x.patched) for x in found], [1, 0])

        rr = subprocess.run(
            [sys.executable, os.path.join(ROOT, "agpatch.py"), "--ls", "--restore"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, encoding="utf-8", errors="replace",
            env=env, cwd=self.dir)
        self.assertEqual(rr.returncode, 0, rr.stderr)
        with open(ls_bin, "rb") as f:
            data = f.read()
        found = ap.scan(data, "x64", ap.GoSymbols(data))
        self.assertEqual([len(x.stock) for x in found], [1, 0])

    def test_all_patches_cli_and_ls_together(self):
        """--all патчит и agy, и language_server, когда оба присутствуют."""
        home = os.path.join(self.dir, "home")
        if os.name == "nt":
            local = os.path.join(self.dir, "localappdata")
            bindir = os.path.join(local, "Programs", "antigravity-cli")
            name = "agy.exe"
        else:
            bindir = os.path.join(home, ".local", "bin")
            name = "agy"
            local = ""
        ext_bin = os.path.join(
            home, ".cursor", "extensions", "google.google-antigravity-2.0.0", "bin")
        os.makedirs(bindir)
        os.makedirs(ext_bin)
        agy = os.path.join(bindir, name)
        ls_bin = os.path.join(ext_bin, "language_server_linux_x64")
        with open(agy, "wb") as f:
            f.write(synth.build_x64("elf"))
        with open(ls_bin, "wb") as f:
            f.write(synth.build_x64("elf"))
        os.chmod(agy, 0o755)
        os.chmod(ls_bin, 0o755)

        env = dict(os.environ, HOME=home, USERPROFILE=home, PATH=os.defpath)
        if local:
            env["LOCALAPPDATA"] = local
        env.pop("XDG_CONFIG_HOME", None)

        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "agpatch.py"), "--all"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, encoding="utf-8", errors="replace",
            env=env, cwd=self.dir)
        self.assertEqual(r.returncode, 0, r.stderr)
        for p in (agy, ls_bin):
            with open(p, "rb") as f:
                data = f.read()
            found = ap.scan(data, "x64", ap.GoSymbols(data))
            self.assertEqual([len(x.patched) for x in found], [1, 1])

    def test_syncs_version_json_sha512_on_patch_and_restore(self):
        """Если рядом лежит agy.version.json, sha512 обновляется при патче и откате."""
        import hashlib
        import json

        agy = self.write("agy", synth.build_x64("elf"))
        orig_bytes = rb(agy)
        orig_sha512 = hashlib.sha512(orig_bytes).hexdigest()
        ver = os.path.join(self.dir, "agy.version.json")
        with open(ver, "w", encoding="utf-8") as f:
            json.dump({"version": "1.5.22", "size": len(orig_bytes), "sha512": orig_sha512}, f)

        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "agpatch.py"), agy],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, encoding="utf-8", errors="replace",
            cwd=self.dir)
        self.assertEqual(r.returncode, 0, r.stderr)
        patched_bytes = rb(agy)
        with open(ver, "r", encoding="utf-8") as f:
            meta_patched = json.load(f)
        self.assertEqual(meta_patched["sha512"], hashlib.sha512(patched_bytes).hexdigest())
        self.assertNotEqual(meta_patched["sha512"], orig_sha512)

        rr = subprocess.run(
            [sys.executable, os.path.join(ROOT, "agpatch.py"), "--restore", agy],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, encoding="utf-8", errors="replace",
            cwd=self.dir)
        self.assertEqual(rr.returncode, 0, rr.stderr)
        with open(ver, "r", encoding="utf-8") as f:
            meta_restored = json.load(f)
        self.assertEqual(meta_restored["sha512"], orig_sha512)

    def test_write_atomic_retries_after_stopping_windows_process(self):
        """На Windows при PermissionError останавливается процесс и запись повторяется."""
        target = self.write("agy.exe", b"old")
        real_os = ap.write_atomic.__globals__["os"]
        saved_name = real_os.name
        saved_replace = real_os.replace
        saved_stop = ap._stop_windows_process
        attempts = [0]

        def fake_replace(src, dst):
            attempts[0] += 1
            if attempts[0] == 1:
                raise PermissionError("locked")
            return saved_replace(src, dst)

        real_os.name = "nt"
        real_os.replace = fake_replace
        ap._stop_windows_process = lambda p: True
        try:
            ap.write_atomic(target, b"new")
        finally:
            real_os.name = saved_name
            real_os.replace = saved_replace
            ap._stop_windows_process = saved_stop

        self.assertEqual(attempts[0], 2)
        with open(target, "rb") as f:
            self.assertEqual(f.read(), b"new")


# ══════════════════════════════════════════════════════════════════════════
#  База runtime.text (firstmoduledata) — фикс сдвига -0x80
# ══════════════════════════════════════════════════════════════════════════

def _elf_add_rela(data, pcln_foff, fn_off, pcln_off, text_va, delta=0x80):
    """Дописать в ELF64 SHT_RELA R_X86_64_RELATIVE на firstmoduledata.

    Четыре релокации с r_offset 0x13000000 + {0,8,0x68,0xb0} имитируют
    firstmoduledata: pcHeader, funcname, pcln и text (text_va+delta).
    """
    text_off, text_addr, _size = ap._elf_text(data)
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    old_table = data[e_shoff:e_shoff + e_shnum * e_shentsize]
    # релокации дописываем в конец файла, таблицу секций — вслед за ними
    rela_off = len(data)
    entries = [
        (0x13000000, pcln_foff),
        (0x13000008, pcln_foff + fn_off),
        (0x13000068, pcln_foff + pcln_off),
        (0x130000b0, text_va),
    ]
    rela_blob = b"".join(
        struct.pack("<QQq", ro, 8, add) for ro, add in entries)
    entry = bytearray(e_shentsize)
    struct.pack_into("<I", entry, 0, 0)        # sh_name
    struct.pack_into("<I", entry, 4, 4)        # SHT_RELA
    struct.pack_into("<Q", entry, 0x10, 0x2000000)
    struct.pack_into("<Q", entry, 0x18, rela_off)
    struct.pack_into("<Q", entry, 0x20, len(rela_blob))
    struct.pack_into("<Q", entry, 0x28, 8)
    struct.pack_into("<I", entry, 0x30, 24)    # sh_entsize
    new_table = old_table + entry
    new_shoff = rela_off + len(rela_blob)
    blob = bytearray(data) + rela_blob + new_table
    struct.pack_into("<Q", blob, 0x28, new_shoff)
    struct.pack_into("<H", blob, 0x3C, e_shnum + 1)
    return bytes(blob)


class TestTextBase(unittest.TestCase):

    def test_synthetic_has_no_firstmoduledata(self):
        s = ap.GoSymbols(synth.build_x64("elf"))
        self.assertEqual(s.base, s.foff)

    def test_elf_rela_sets_base_plus_80(self):
        data = synth.build_x64("elf")
        # pclntab лежит в хвосте файла; найдём его начало
        m = ap.PCLNTAB_MAGIC.search(data)
        self.assertIsNotNone(m)
        fn_off = struct.unpack_from("<Q", data, m.start() + 32)[0]
        pcln_off = struct.unpack_from("<Q", data, m.start() + 64)[0]
        patched = _elf_add_rela(data, m.start(), fn_off, pcln_off, text_va=0x1000 + 0x80)
        s = ap.GoSymbols(patched)
        self.assertTrue(s.ok)
        self.assertEqual(s.base, s.foff + 0x80)
        # entryoff из functab теперь должен сдвигать поиск
        st, sz = s.body(0)
        self.assertEqual(st, s.foff + 0x80 + (synth.S1_SLOT * synth.FUNC_STRIDE))

    def test_bad_base_relocation_ignored(self):
        data = synth.build_x64("elf")
        m = ap.PCLNTAB_MAGIC.search(data)
        fn_off = struct.unpack_from("<Q", data, m.start() + 32)[0]
        pcln_off = struct.unpack_from("<Q", data, m.start() + 64)[0]
        # текст лежит в .text по VA 0x1000; адрес вне секции → база = foff
        patched = _elf_add_rela(data, m.start(), fn_off, pcln_off, text_va=0xFFFF0000)
        s = ap.GoSymbols(patched)
        self.assertEqual(s.base, s.foff)


class TestModernImprovements(Tmp):

    def _run(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(ROOT, "agpatch.py")] + list(args),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, encoding="utf-8", errors="replace")

    def test_version_flag(self):
        r = self._run("--version")
        self.assertEqual(r.returncode, 0)
        self.assertIn(ap.VERSION, r.stdout)

    def test_ide_patched_regex_uses_word_boundary(self):
        # resetIsTierGCPTos(),trueFlag не должно ложно считаться пропатченным
        data = b"resetIsTierGCPTos(),trueFlag){}"
        self.assertEqual(ap.ide_state(data), "unknown")
        self.assertEqual(ap.ide_state(b"resetIsTierGCPTos(),true){}"), "patched")

    def test_ide_check_returns_nonzero_for_unknown_and_ambiguous(self):
        unk = self.write("main_unk.js", b"console.log(1);")
        r = self._run("--ide", "--check", unk)
        self.assertEqual(r.returncode, 1)

        amb = self.write(
            "main_amb.js",
            b"resetIsTierGCPTos(),this._a.isGoogleInternal){}"
            b"resetIsTierGCPTos(),true){}")
        r = self._run("--ide", "--check", amb)
        self.assertEqual(r.returncode, 1)

    def test_json_status_and_check_for_cli_and_ide(self):
        bin_path = self.write("agy", synth.build_x64("elf"))
        r = self._run("--status", "--json", bin_path)
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["kind"], "cli")
        self.assertEqual(data[0]["state"], "stock")
        self.assertEqual(data[0]["arch"], "x64")
        self.assertIn("sites", data[0])
        self.assertGreater(len(data[0]["sites"]), 0)

        ide_path = self.write("main.js", ide_main_js())
        r2 = self._run("--ide", "--check", "--json", ide_path)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        ide_data = json.loads(r2.stdout)
        self.assertEqual(len(ide_data), 1)
        self.assertEqual(ide_data[0]["kind"], "ide")
        self.assertEqual(ide_data[0]["state"], "stock")
        self.assertIn("watched", ide_data[0])

    def test_json_requires_status_or_check(self):
        bin_path = self.write("agy", synth.build_x64("elf"))
        r = self._run("--json", bin_path)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--json", r.stderr)

    def test_all_succeeds_without_cli_when_no_targets(self):
        home = os.path.join(self.dir, "empty_home")
        os.makedirs(home)
        env = dict(os.environ, HOME=home, USERPROFILE=home, PATH=self.dir)
        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "agpatch.py"), "--all", "--status", "--json"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, encoding="utf-8", errors="replace",
            env=env)
        # Если в системе нет глобального agy (например, в /usr/bin), вывод [] и код 0
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertIsInstance(data, list)

    def test_hash_file_matches_sha256(self):
        payload = b"hello" * 10000
        p = self.write("blob", payload)
        self.assertEqual(ap.hash_file(p), ap.sha256(payload))
        self.assertEqual(ap.hash_file(p, "sha512"),
                         hashlib.sha512(payload).hexdigest())

    def test_write_atomic_patched_replaces_exact_offsets(self):
        p = self.write("bin", b"0123456789abcdef")
        ap.write_atomic_patched(p, [(2, b"XX"), (10, b"YYYY")])
        self.assertEqual(rb(p), b"01XX456789YYYYef")

    def test_fast_skip_unchanged_after_quiet_patch(self):
        agy = self.write("agy", synth.build_x64("elf"))
        r = self._run("--quiet", agy)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(ap._fast_skip_unchanged(agy))
        # Меняем содержимое (размер и/или mtime) — быстрый пропуск должен выключиться
        with open(agy, "ab") as f:
            f.write(b"\x00")
        self.assertFalse(ap._fast_skip_unchanged(agy))

    def test_mapped_file_handles_empty_file(self):
        p = self.write("empty", b"")
        with ap._MappedFile(p) as data:
            self.assertEqual(data, b"")

    def test_doctor_json_output(self):
        home = os.path.join(self.dir, "empty_home")
        os.makedirs(home)
        env = dict(os.environ, HOME=home, USERPROFILE=home, PATH=self.dir)
        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "agpatch.py"), "--doctor", "--json"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, encoding="utf-8", errors="replace",
            env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        info = json.loads(r.stdout)
        self.assertEqual(info["version"], ap.VERSION)
        self.assertIn("autostart", info)
        self.assertIsInstance(info["targets"], list)

    def test_resign_ide_macos_clears_quarantine_and_verifies(self):
        calls = []

        class FakeResult:
            def __init__(self, rc=0, stderr=""):
                self.returncode = rc
                self.stderr = stderr

        saved_plat = ap.sys.platform
        saved_spawn = ap._spawn
        ap.sys.platform = "darwin"
        ap._spawn = lambda cmd, text=True: (calls.append(cmd), FakeResult(0))[1]
        try:
            msg = ap.resign_ide_macos("/Applications/Antigravity IDE.app/Contents/Resources/app/out/main.js")
        finally:
            ap.sys.platform = saved_plat
            ap._spawn = saved_spawn

        self.assertEqual(msg, "бандл подписан ad-hoc и проверен")
        self.assertEqual([c[0] for c in calls], ["xattr", "codesign", "codesign"])
        self.assertIn("--verify", calls[2])

    def test_resign_macos_reports_verify_failure(self):
        class FakeResult:
            def __init__(self, rc=0, stderr=""):
                self.returncode = rc
                self.stderr = stderr

        seq = [FakeResult(0), FakeResult(1, "invalid signature")]
        saved_plat = ap.sys.platform
        saved_spawn = ap._spawn
        ap.sys.platform = "darwin"
        ap._spawn = lambda cmd, text=True: seq.pop(0)
        try:
            msg = ap.resign_macos("/tmp/agy")
        finally:
            ap.sys.platform = saved_plat
            ap._spawn = saved_spawn

        self.assertIn("codesign --verify:", msg)
        self.assertIn("invalid signature", msg)


class TestMeaningAndSelftest(unittest.TestCase):
    def test_x64_s1_166_with_prefix_nop(self):
        site = ap.X64HasValidAuth()
        # cmp byte [rax+8], 0 ; 66 90 ; je +0x47
        stock = b"\x80\x78\x08\x00\x66\x90\x74\x47"
        self.assertIsNotNone(site.inner.fullmatch(stock))
        self.assertIsNone(ap.meaning_failure(site, stock, 0, False))

        patched = site.patch(stock, 0)
        self.assertEqual(patched, b"\xc6\x40\x08\x01\x90\x90\x90\x90")
        self.assertIsNotNone(site.inner_patched.fullmatch(patched))
        self.assertIsNone(ap.meaning_failure(site, patched, 0, True))
        # В 8-байтной форме цель je утеряна -> откат только по sidecar.
        self.assertIsNone(site.restore(patched, 0))

    def test_meaning_failure_rejects_unknown_opcode_and_mismatch(self):
        site = ap.X64HasValidAuth()
        # Незнакомый опкод (0x0F 0x0B = ud2) -> декодер отказывает.
        self.assertIsNotNone(ap.meaning_failure(site, b"\x0f\x0b\x00\x00\x00\x00", 0, False))
        # Другая инструкция (xor eax, eax; ret) не совпадает с ожидаемым cmp/je.
        self.assertIsNotNone(ap.meaning_failure(site, b"\x31\xc0\xc3", 0, False))

    def test_selftest_ok_on_synth_elf_and_detects_bad_base(self):
        data = synth.build_x64("elf")
        syms = ap.GoSymbols(data)
        found = ap.scan(data, "x64", syms)
        checks = ap.selftest(data, syms, found)
        self.assertFalse(any(crit and not ok for crit, ok, _n, _d in checks))
        self.assertEqual(syms.bodies_outside_text(), 0)

        # Сдвигаем базу за пределы .text — selftest обязан поймать.
        syms.base = syms.foff + syms.text_size + 0x1000
        self.assertGreater(syms.bodies_outside_text(), 0)
        bad_checks = ap.selftest(data, syms, found)
        self.assertTrue(any(crit and not ok for crit, ok, _n, _d in bad_checks))

    def test_sites_meaning_gate_blocks_bad_patch(self):
        site = ap.X64HasValidAuth()
        f = ap.Found(site, [0], [], "по шаблону")
        msgs = []
        ok = ap.sites_meaning_gate(b"\x31\xc0\xc3\x90\x90\x90", [f], msgs.append)
        self.assertFalse(ok)
        self.assertTrue(any("смысл не сошёлся" in m for m in msgs))

    def test_locate_reports_symbol_fallback_mode(self):
        class DummySyms:
            ok = True

            def families(self, _pat):
                return [0]

            def body(self, _i):
                return 0, 4

        site = ap.X64HasValidAuth()
        data = b"\x00\x00\x00\x00"
        stock, patched, mode = site.locate(data, DummySyms())
        self.assertEqual(stock, [])
        self.assertEqual(patched, [])
        self.assertEqual(mode, "по символам (1 функц.), по шаблону пусто")
