#!/usr/bin/env python3
"""agpatch-test — живая проверка, что автопатч agy действительно работает.

Проверяет три вещи:
  1. файл сейчас пропатчен (площадка на месте);
  2. юниты автопатча включены и запущены;
  3. ГЛАВНОЕ: если вернуть стоковый бинарник, systemd сам перепатчит его
     в течение нескольких секунд — то есть обновление agy не сломает патч.

Третий пункт настоящий: он временно откатывает патч, ждёт автопатч
и проверяет результат. При неудаче возвращает патч вручную.
"""
import os
import subprocess
import sys
import time

AGY = os.path.expanduser("~/.local/bin/agy")
PATCHER = os.path.expanduser("~/.local/bin/agpatch-linux")
USER = f"{os.environ.get('USER', 'alex')}@.host"


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def systemctl(*args):
    return run(["systemctl", "--user", f"--machine={USER}", *args])


def patched() -> bool:
    r = run([PATCHER, "--check", AGY])
    return r.stdout.count("пропатчена") == 2


def main() -> int:
    ok = True

    print("1. состояние файла")
    r = run([PATCHER, "--check", AGY])
    for line in r.stdout.strip().splitlines():
        print("   " + line.strip())
    if patched():
        print("   -> патч на месте")
    else:
        print("   -> НЕ пропатчен")
        ok = False

    print("\n2. юниты автопатча")
    # agpatch.service — oneshot, поэтому после выполнения он честно inactive;
    # проверять надо, что он enabled (запустится при входе) и что последний
    # запуск завершился успешно.
    for unit, need_active in (("agpatch.path", True), ("agpatch.service", False)):
        active = systemctl("is-active", unit).stdout.strip()
        enabled = systemctl("is-enabled", unit).stdout.strip()
        print(f"   {unit}: {active}, {enabled}")
        if enabled != "enabled":
            ok = False
        if need_active and active != "active":
            ok = False
    result = systemctl("show", "-p", "Result", "--value", "agpatch.service").stdout.strip()
    print(f"   последний запуск: {result or 'нет'}")
    if result not in ("success", ""):
        ok = False

    print("\n3. живой тест: откатываю патч и жду, что systemd вернёт его сам")
    # Подмена файла безопасна и для работающего процесса (он держит старый
    # inode), поэтому мешает только интерактивный agy, куда вводят руками.
    busy = [p for p in run(["pgrep", "-ax", "agy"]).stdout.splitlines()
            if " acp" not in p]
    if busy:
        print(f"   пропущено: запущен интерактивный agy (pid "
              f"{busy[0].split()[0]}), закрой его и повтори")
    else:
        if run([PATCHER, "--restore", AGY]).returncode != 0:
            print("   не удалось откатить — проверка невозможна")
            return 1
        print("   патч снят, ждём автопатч...")
        deadline = time.time() + 25
        fixed_at = None
        while time.time() < deadline:
            time.sleep(1)
            if patched():
                fixed_at = time.time()
                break
        if fixed_at:
            print("   -> автопатч сработал, файл снова пропатчен")
        else:
            print("   -> автопатч НЕ сработал; возвращаю патч вручную")
            run([PATCHER, AGY])
            ok = False

    print("\nИтог:", "всё работает" if ok else "есть проблемы, см. выше")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
