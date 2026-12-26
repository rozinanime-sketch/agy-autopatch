# agy-autopatch (`agpatch`) — снятие проверки региона в Google Antigravity

[English](README.md) · **Русский** · [中文](README.zh.md)

<p align="center">
  <img src="assets/hero-banner.svg" alt="agy-autopatch banner" width="100%">
</p>

[![Tests](https://github.com/rozinanime-sketch/agy-autopatch/actions/workflows/tests.yml/badge.svg)](https://github.com/rozinanime-sketch/agy-autopatch/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Патчер для **[Google Antigravity](https://antigravity.google/)**, который снимает **клиентские** проверки региона и eligibility (`"not available in your location"`, `"Unable to verify account eligibility"`) и **переживает обновления программы**.

Поддерживает **CLI (`agy`)**, **Antigravity IDE (`main.js`)** и отдельные бинарники **`language_server`** (расширения VS Code / Cursor / Windsurf / Antigravity) на **Linux, macOS и Windows (x86-64 и ARM64)**.

* **Ноль зависимостей:** один скрипт на стандартной библиотеке Python 3.6+ (`agpatch.py`), либо готовый **`agpatch.exe`** для Windows (в разделе [Releases](https://github.com/rozinanime-sketch/agy-autopatch/releases)).
* **Переживает обновления:** ищет Go-функции по таблице символов `pclntab` вместо хрупких фиксированных смещений и автоматически перепатчивается через `systemd --user` (`path`-юнит), `launchd` (`WatchPaths`) или Планировщик Windows.
* **Патчит все установленные копии:** находит сразу все `agy` в системе (например, и `~/.local/bin/agy`, и `~/.gemini/bin/agy`), IDE и `language_server` одной командой (`--all`).

## Быстрая установка

**Linux / macOS / Git Bash (одной строкой):**

```sh
curl -fsSL https://raw.githubusercontent.com/rozinanime-sketch/agy-autopatch/master/install.sh | sh
```

**Windows (PowerShell, без установки Python):**

```powershell
irm https://raw.githubusercontent.com/rozinanime-sketch/agy-autopatch/master/install.ps1 | iex
```

Или скачайте `agpatch.exe` из [**GitHub Releases**](https://github.com/rozinanime-sketch/agy-autopatch/releases) и запустите двойным кликом (либо `agpatch.exe --all`).

```
$ agpatch --check
файл:    /home/user/.local/bin/agy
формат:  elf, x64, 285426664 байт
sha256:  13fb63aa43f4e046…
  x64_s1    hasValidAuth (PersonalAuthValidator.Validate) пропатчена @0x9D25994
  x64_s2    eligibility (handleAuthResult.func1)         пропатчена @0xA505012
уже пропатчено: x64_s1 @0x9D25994, x64_s2 @0xA505012
```

---

## Как именно обходится клиентская защита

Antigravity поставляется в трёх видах, и `agpatch` работает с каждым на том уровне, где сидит проверка:

```
┌─────────────────────────────────────────────────────────────────────────┐
│ 1. Antigravity CLI (agy) и отдельный language_server (Go-бинарники)     │
│    Разбор ELF/PE/Mach-O -> таблица символов Go pclntab -> поиск тела:   │
│      • authclient.(*PersonalAuthValidator).Validate  (x64_s1 / arm64_a1)│
│      • authclient.checkEnterpriseOnboarding                             │
│      • backend.(*ServerBackend).handleAuthResult.func1 (x64_s2/arm64_a2)│
│    Чтение регистра прямо из байтов инструкции -> принудительно valid    │
│    auth / пропуск сброса по eligibility. Правка байтов той же длины     │
│    + сохранение оригинала в .agpatch.json для побайтового отката.       │
├─────────────────────────────────────────────────────────────────────────┤
│ 2. Antigravity IDE (Electron / форк VS Code)                            │
│    resources/app/out/main.js:                                           │
│      resetIsTierGCPTos(),this._*.isGoogleInternal  ->  ... ,true        │
│    Очистка кэша байткода V8 (CachedData, Code Cache/js) + ad-hoc        │
│    переподпись бандла на macOS, чтобы изменённый JS реально выполнился. │
├─────────────────────────────────────────────────────────────────────────┤
│ 3. Выживание при обновлениях                                            │
│    Linux systemd --user (.path) / macOS launchd (WatchPaths) / Windows  │
│    schtasks следят за всеми найденными agy, IDE и language_server.      │
└─────────────────────────────────────────────────────────────────────────┘
```

Поскольку Go-площадки ищутся по **имени функции** в `pclntab`, а регистр считывается из самой инструкции, сдвиги стека между версиями (например, `[rsp+0x70]` → `[rsp+0x78]` между `1.5.18` и `1.5.22`) патчер не ломают.

---

## Границы: чего этот патч НЕ делает

**Он не заменяет VPN/прокси для серверных проверок по IP.**

| Проверка | Где | Снимается патчем |
|---|---|---|
| «not available in your location» / «Unable to verify account eligibility» | в клиенте | **да** |
| `400 User location is not supported for the API use.` | на сервере Google | **нет** |

> **Экспериментальный модуль:** см. [**`agroute/`**](agroute/README.md) — необязательный модуль на Rust (Tkinter GUI, EN/RU/ZH, официальный белый список на 222 страны), который проверяет страну выхода и запускает `agy` через ваш прокси/VPN или личный Cloudflare Worker. Работа зависит от провайдера и региона.

Строки `User location is not supported` в бинарнике нет вообще — её возвращает сервер Google по вашему IP. Проверено на реальном российском IP без прокси:

```
claude-sonnet-4-6     -> WORKS
gpt-oss-120b-medium   -> WORKS
gemini-3.8-flash-low  -> FAILED_PRECONDITION (code 400)
```

То есть после патча **не-Gemini модели работают без VPN; для Gemini нужен прокси или VPN**.

<details>
<summary>Заметка про доступность моделей на стороне сервера</summary>

Набор доступных моделей приходит с сервера (`fetchAvailableModels`) и от патча не зависит. В конце ноября 2026 аккаунт получал Gemini, Claude и gpt-oss; со 2 декабря тот же аккаунт видел в `agy models` только Gemini — Claude и gpt-oss убрали на стороне Google (проверено и на 1.5.18, и на 1.5.22). Если модели нет в каталоге, `--model` вернёт `model X is not recognized`, и локальный патч этого не изменит.

</details>

---

## Требования

**Python 3.6 или новее** — больше ничего. Ни pip, ни виртуального окружения,
ни зависимостей: только стандартная библиотека (`argparse, hashlib, json, os,
re, shutil, struct, subprocess, sys`).

Проверено запуском на настоящих 3.6, 3.7, 3.8, 3.11, 3.13 и 3.14 — в том
числе сам патч, а не только `--check`. Три теста в наборе следят за границей:
`bytes.hex(sep)` появился в 3.8, `subprocess.run(capture_output=)` в 3.7,
и оба однажды уже ломали патч на старых версиях.

## Установка

```sh
git clone <этот-репозиторий> && cd agpatch
./install.sh
```

Или одной строкой, без клонирования:

```sh
curl -fsSL https://raw.githubusercontent.com/rozinanime-sketch/agy-autopatch/master/install.sh | sh
```

Скрипт поставит патчер в `~/.local/bin/agpatch`, проверит, что он находит площадки
в вашем билде, и настроит автопатч:

- **Linux** — два юнита `systemd --user`: `agpatch.service` (запускается один раз
  при входе в систему) и `agpatch.path` (срабатывает в момент, когда agy
  обновился). Периодического таймера нет: он опрашивал файл каждые 10 минут,
  хотя изменение файла и так видно сразу;
- **macOS** — launchd-агент: `RunAtLoad` (при входе) и `WatchPaths` (при
  обновлении). `StartInterval` тоже не нужен;
- **Windows** — две задачи Планировщика: `agpatch` при входе в систему и
  `agpatch-hourly` раз в час как страховка (аналога systemd path-юнита там нет).

Если нужен только патчер без автозапуска: `./install.sh --no-autostart`.

Удалить: `./install.sh --uninstall` (старый `agpatch.timer` тоже уберётся).

## Ручное использование

```sh
agpatch                 # пропатчить все найденные бинарники agy
agpatch --all           # CLI, Antigravity IDE и language_server
agpatch --ide           # только Antigravity IDE (main.js)
agpatch --ls            # только отдельные бинарники language_server
agpatch --check         # только показать состояние
agpatch --restore       # снять патч
agpatch /путь/к/agy     # указать бинарник явно
agpatch --quiet         # молчать, если уже пропатчено (быстрый пропуск по size+mtime_ns)
agpatch --status        # по одной строке на бинарник: патч и автопатч
agpatch --doctor        # диагностика: версия, Python, автопатч, права и все цели
agpatch --json          # машиночитаемый JSON для --status, --check или --doctor
agpatch --version       # показать версию agpatch
agpatch --no-notify     # не показывать уведомление при неудаче
```

Бинарники читаются через `mmap.ACCESS_READ` с `madvise` (личная память
`RssAnon` ≈ `9 МБ`), а запись идёт атомарно чанками по 4 МБ без полной копии
файла в куче Python. На Linux `install.sh` дополнительно следит за
существующими папками расширений, чтобы обновление `language_server` в новый
версионный каталог тоже запускало `agpatch.service`.

Коды возврата: `0` — пропатчено или уже было; `1` — площадки не найдены
(версия изменилась) или откат невозможен. В случае `1` файл **не изменяется**,
а на рабочем столе показывается уведомление (Linux `notify-send`, macOS
`osascript`). Это важно именно для автопатча: без него о поломке после
обновления agy узнаёшь только по странным ответам агента.

`--status` и `--doctor` выглядят так:

```
$ agpatch --status
патч на месте: /home/user/.local/bin/agy (x64, 272 МБ) · автопатч включён (systemd)

$ agpatch --doctor
agpatch 1.2.0 · Python 3.14.10 · linux
автопатч: включён (systemd), путей слежения: 4
  [cli] patched   (rw, auto) /home/user/.local/bin/agy
  [ide] patched   (rw, auto) /home/user/.local/share/antigravity-ide/resources/app/out/main.js
```

## Два продукта — две разные проверки

Antigravity выпускается как две отдельные программы, и патчатся они по-разному:

| | CLI (`agy`) | Antigravity IDE |
|---|---|---|
| что это | один Go-бинарник | Electron-приложение (форк VS Code) |
| где проверка | Go-функции **внутри** бинарника | JavaScript в `resources/app/out/main.js` |
| что делает патч | правит машинный код | заменяет JS-выражение на `true` |
| language server | вкомпилирован | скачивается при первом запуске |

Проверка в IDE стоит после `resetIsTierGCPTos(),`:

```js
resetIsTierGCPTos(),this._productService.isGoogleInternal){ ... }
```

`isGoogleInternal` — «это сотрудник Google?». Ветка для внутренних проходит без
проверки региона, внешняя уходит в выбор проекта и падает на eligibility. Патч
делает условие `true`:

```js
resetIsTierGCPTos(),true){ ... }
```

Имя поля минифицируется и меняется от сборки к сборке, поэтому шаблон ловит
любое `this._<что угодно>.isGoogleInternal`, а не фиксированную строку.

В основном бинарнике IDE этой проверки **нет**: в `antigravity-ide` (190 МБ)
ноль вхождений `PersonalAuthValidator`, а файла `language_server` в архиве нет
вовсе. Патчить бинарник было бы бесполезно.

`--all` патчит оба продукта; если IDE не установлена — это не ошибка, у
большинства стоит только CLI. Патч IDE хранит sidecar с исходным выражением:
минифицированное имя поля после замены вычислить неоткуда.

После патча IDE её надо перезапустить: она кэширует скомпилированный
JavaScript, и патчер удаляет `CachedData` и `Code Cache/js`, чтобы старый код не
выполнился снова.

На macOS правка `main.js` ломает подпись бандла, поэтому патчер подписывает его
заново (`codesign --force --deep --sign -`).

Gemini без VPN не заработает ни там, ни там: этот отказ серверный.

## Где лежит бинарник

Патчер ищет его сам: `agy` в `PATH`, затем `~/.local/bin`, `~/bin`,
`/usr/local/bin`, `/opt/homebrew/bin`, `/usr/bin`, `~/.gemini/bin`.
Для Windows — `%LOCALAPPDATA%\Programs\antigravity-cli` и соседние пути.

Важно: начиная с версий 1.x language server **вкомпилирован в сам `agy`** —
отдельного файла `language_server` на Linux нет, поэтому патчится один файл.

---

## Какие проверки снимаются

### 1. `hasValidAuth` — `PersonalAuthValidator.Validate`

Это то, что патчит оригинальный `agpatch.exe` под Windows.

x86-64:

```
48 85 db           test rbx,rbx
75 xx              jne  <отказ>
80 78 08 00        cmp  byte [rax+8],0     <- патч
74 xx              je   <отказ>
48 8b 54 24 70     mov  rdx,[rsp+0x70]
```

становится

```
c6 40 08 01        mov  byte [rax+8],1
90 90              nop ; nop
```

ARM64 — та же семантика, другими инструкциями:

```
03 20 40 39        ldrb w3,[x0,#8]
a3 01 00 36        tbz  w3,#0,<отказ>      <- патч
e3 13 48 a9        ldp  x3,x4,[sp,#0x80]
```

становится

```
23 00 80 52        mov  w3,#1
03 20 00 39        strb w3,[x0,#8]
```

### 2. `handleAuthResult.func1` — появилась в 1.5.18

Новый гейт. Решение принимается по тому же флагу, но **до** вызова первой
проверки, поэтому патча №1 для него недостаточно: сессия падала с
`Eligibility check failed: ... not currently available in your location`.

x86-64:

```
48 85 c0                    test rax,rax
0f 85 xx xx xx xx           jne  <...>
48 85 c9                    test rcx,rcx
0f 84 xx xx xx xx           je   <хороший путь>
80 79 08 00                 cmp  byte [rcx+8],0     <- патч
0f 85 xx xx xx xx           jne  <Account ineligible>
48 89 c8                    mov  rax,rcx
```

становится

```
c6 41 08 01                 mov  byte [rcx+8],1
e9 xx xx xx xx              jmp  <хороший путь>      (rel32 из исходной jne)
90                          nop
```

ARM64 — `ldrb w2,[x0,#8] ; tbnz w2,#0,<good>` → `mov w2,#1 ; tbnz ...`.

Смещения `jmp`/`je` **не зашиты**: они вычисляются из уцелевшей ветки,
поэтому патч переживает пересборку с другими адресами.

---

## Что изменилось в antigravity-cli 1.6.x: unified-вход

С версии 1.5.31 Google добавил *unified*-путь входа через Google
(`unified_oauth.go`), и он включён по умолчанию (`AGY_UNIFIED_LOGIN=1`;
переменная также понимает `on`/`true` и `0`/`gcp`/`consumer` для старого
пути). Новый путь срабатывает при **свежем входе**, а не при обновлении
токена: старая сессия может ещё работать, но следующий `agy login` попадает
в новый поток:

* `auth.RunCLILogin` → `unifiedGoogleSignIn` → `(*AuthClient).LoginUnified`
* `authclient.DiscoverUnifiedPlans` / `discoverUnifiedPlanDecision` запрашивает
  планы у сервера. Сервер может вернуть поле `refusal` — например,
  `Your current account is not eligible for Antigravity, because it is not
  currently available in your location.` Эта строка есть не в бинарнике:
  проверка серверная (регион/IP), патчем её не снять.
* `unifiedLoginFlow.usesLoginPlanSelection` (возвращает `true`) предлагает
  выбрать план; его проверяют `ValidateConsumerPlan` и
  `checkFreeTierEligibility`.
* Проверка `AGY_UNIFIED_LOGIN` вкомпилирована инлайном в ~48 местах в 39
  функциях, поэтому заглушить одну `unifiedLoginEnabled` недостаточно.

Старые клиентские проверки (`PersonalAuthValidator.Validate`,
`handleAuthResult.func1`) в 1.6.4 на месте и по-прежнему патчатся.

### Площадки выбора плана (x64_u1..u6, agy 1.6+)

Клиентская половина unified-пути теперь тоже патчится. Этих шести площадок
нет в 1.5.x, поэтому они помечены `optional`: на 1.5.22 их отсутствие — не
ошибка, и старый бинарник патчится ровно как раньше.

| id | функция | что делает патч |
|----|---------|-----------------|
| `x64_u1` | `authclient.unifiedLoginFlow.usesLoginPlanSelection` | `mov eax,1` → `xor eax,eax` (false) |
| `x64_u2` | `authclient.(*unifiedLoginFlow).usesLoginPlanSelection` | то же, сохраняя проверку nil |
| `x64_u3` | `authclient.checkFreeTierEligibility` | `xor eax,eax; ret` (false) |
| `x64_u4` | `authclient.ValidateConsumerPlan` | `je ok` → `jmp ok`: проба потребительского плана проходит всегда |
| `x64_u5` | `store.(*Store).HasEligibilityBlock` | `xor eax,eax; ret` (блока нет) |
| `x64_u6` | `store.(*Store).ShouldStartUnifiedPlanSelection` | `xor eax,eax; ret` (окно выбора плана не открывается) |

`backend.(*ServerBackend).NeedsPlanSelection` читает поток через
`authclient.(*AuthClient).UsesPlanSelection`, а тот зовёт метод из
`x64_u1`/`x64_u2` — поэтому двух площадок достаточно, чтобы выключить всю
проверку плана.

Чего бинарный патч не достаёт — **серверного ответа**. Со всеми восемью
площадками `agy -p` всё равно отвечает
`FAILED_PRECONDITION (code 400): User location is not supported for the API
use.`, и стоковый 1.6.4 отвечает точно так же; в логе —
`aicode_scope.go: LOCATION_NOT_ELIGIBLE` и откат на CCPA. Отказ по выбору
плана снят, отказ по локации остался: его решает адрес запроса, а не клиент.

### Зачем в 1.6.4 понадобился фикс базы `runtime.text`

Смещения `entryoff` в Go pclntab отсчитываются от `runtime.text`, а не от
начала секции `.text`. В 1.6.4 `firstmoduledata.text` = `Va(.text) + 0x80`:
первые 0x80 байт `.text` — не Go-код, и `body()`, считавший от начала `.text`,
промахивался мимо каждого символа на 0x80. Теперь патчер берёт базу из
`firstmoduledata`:

* PIE ELF — релокации `R_*_RELATIVE` в `.rela.dyn` (`+0x00` pcHeader,
  `+0x08` funcname, `+0x68` pcln, `+0xb0` text);
* не-PIE ELF / PE / Mach-O — те же поля прямо в data-секциях;
* ничего не найдено — откат на начало `.text`, как раньше.

Проверено на 1.6.4 (`base = 0xa222080`) и 1.5.22 (`base = 0x7839080`): поиск
по символам обеих старых площадок работает на обоих бинарниках, в наборе —
110 тестов.

---

## Откат

Патч сохраняет рядом файл `agy.agpatch.json` с исходными байтами площадок —
это делает откат точным на любой платформе, включая ARM64, где исходный
дисплейсмент `tbz` не восстановить вычислением.

Если sidecar потерян, откат на x86-64 всё равно работает (байты вычисляются
из уцелевших инструкций), а на ARM64 патчер честно сообщит, что нужен sidecar.

## Новая версия agy

Патчер не привязан к версии. Жёсткие байтовые сигнатуры ломаются при малейшей
правке кода: между 1.5.18 и 1.5.22 Google сдвинул стек на восемь байт
(`mov rdx,[rsp+0x70]` → `[rsp+0x78]`), и старый якорь перестал находиться.
Поэтому поиск устроен иначе:

```
1. разобрать таблицу символов Go (pclntab) — она есть в любой сборке
2. найти по ИМЕНИ функции нужного пакета
3. искать короткий шаблон только внутри тела этой функции
```

Имена `authclient.(*PersonalAuthValidator).Validate` и
`backend.(*ServerBackend).handleAuthResult.func1` — это часть Go-кода, они
переживают смену версии так же, как переживает её сама логика аутентификации.
Внутри функции шаблон короткий (`cmp byte [reg+8],0` плюс условный переход),
а **регистр и смещение читаются из найденных байтов**: патч пишет в то же поле,
которое проверял оригинал. Так что даже смена `rax` на `rbx` или `[x0,#8]`
на другое поле не собьёт патч.

Проверено: 1.5.18 и 1.5.22, все восемь платформ, цикл «патч → откат» побайтово.

Если pclntab не разобрать (неизвестная упаковка), патчер честно скажет об этом
и откатится на длинные байтовые сигнатуры по всему файлу — менее устойчиво,
но лучше, чем ничего.

### Что именно проверяется у pclntab

Магического числа недостаточно: подделанная таблица с правдоподобными полями
тоже его содержит. Патчер требует от таблицы следующее.

| проверка | от чего защищает |
|---|---|
| `ptrSize == 8`, `minLC` = 1 или 4 | таблица другой архитектуры |
| `nfunc` в разумных пределах, блок `functab` внутри файла | смещения за концом файла |
| поля `pcHeader` идут по порядку (`funcname` раньше `pcln`) | перепутанные поля с правдоподобным видом |
| `entryoff` монотонно растут и лежат внутри `.text` | таблица не та или `nfunc` завышен |
| 17 записей `functab` разрешаются в непустые имена | испорченные `funcoff` |

Последняя проверка важнее остальных: у настоящей таблицы любая запись даёт
непустое имя, а у испорченной `funcoff` уводит в произвольное место файла.
Проверяется выборка, а не одна запись — единственная может случайно попасть
в валидное место. Полный проход по 200 тысячам записей стоил бы ещё ~150 мс,
поэтому точек 17.

Всё это вместе стоит около 30 мс из 800 — то есть меньше 4% времени запуска,
и каждая проверка уже отработала на реальном баге.

### Тесты

```sh
python3 -m unittest discover -s tests -v
```

Нужен Python 3.6+ и только стандартная библиотека. Тесты гоняются в CI на
Linux, macOS и Windows (Python 3.11 и 3.13) плюс в контейнерах 3.6, 3.7 и 3.8 —
см. `.github/workflows/tests.yml`.

Настоящий agy для тестов не нужен: `tests/synth.py` собирает в памяти
маленькие ELF, PE и Mach-O с площадками внутри (байты сняты с реального
бинарника 1.5.22 и сверены с дизассемблером). Проверяется разбор всех
форматов, определение архитектуры, поиск по именам и по байтовым шаблонам,
цикл «патч → откат» байт в байт, порча sidecar, частичный откат и
одновременные запуски.

Правило: находка ревью либо воспроизводится тестом, либо считается теорией.
Это единственное, что удерживает проект от бесконечных правок «на всякий
случай».

### Одновременные запуски

Патч — это «прочитать файл, изменить, записать». Если два процесса сделают это
одновременно, второй запишет результат, посчитанный по устаревшей копии, и
sidecar разойдётся с файлом. Поэтому патчер берёт эксклюзивную блокировку
(`fcntl.flock` на `<бинарник>.agpatch.lock`) **до** чтения файла и держит до
конца записи; `--check` и `--status` только читают и блокировку не берут.

На Windows `fcntl` нет, поэтому используется `msvcrt.locking` — та же
эксклюзивная блокировка, только другими средствами. Без неё две задачи
Планировщика (`agpatch` при входе и `agpatch-hourly`) могли совпасть и
рассинхронизировать sidecar.

Между подменой бинарника и записью sidecar есть окно. Оно закрыто так: сначала
кладётся sidecar с полем `"pending": true`, затем файл заменяется, затем
`pending` снимается. Если процесс убьют посередине, следующий запуск такой
sidecar примет только убедившись, что **все** записанные в нём патчи реально
лежат в файле; иначе исходные байты останутся нетронутыми, а откат пойдёт
вычислением.

### Границы и классы контейнеров

`name()` и `body()` не полагаются на корректность таблицы: индекс обязан
попадать в диапазон, `funcoff` — внутрь блока имён, `start` — внутрь файла,
имя — не длиннее 4096 байт. У последней функции конец тела берётся из размера
секции `.text`, а не из фиксированного лимита.

`_elf_text()` учитывает класс: в ELF32 `e_shoff` — четырёхбайтовое поле по
смещению 0x20, в ELF64 — восьмибайтовое по 0x28. Big-endian ELF отвергается
явно, а не читается как little-endian: иначе смещения выглядели бы
правдоподобно и патч встал бы не туда.

На случай, когда Google поменяет **саму структуру** (переименует функции или
перепишет логику), остаётся страховка: патчер не меняет файл, если площадки не
найдены однозначно:

```
площадки не найдены однозначно: ['x64_s2']. Версия изменилась — нужна новая
сигнатура (см. README). Файл не изменён.
```

и выходит с кодом `1`. Автопатч в этом случае **ничего не портит** — бинарник
остаётся рабочим, просто без патча. Именно так и произошло при переходе на
1.5.22: система не сломала agy, а дождалась обновления сигнатуры.

Полезно при разборе: `llvm-objdump -d --arch-name=aarch64` для ARM64,
`objdump -D -b binary -m i386:x86-64 -M intel` для x86-64.

---

## Проверенные сборки

Сигнатуры сверены на официальных сборках **1.5.18** и **1.5.22** (манифесты
`antigravity-cli-auto-updater`), по одной площадке каждого вида в каждой:

| сборка | площадка 1 | площадка 2 |
|---|---|---|
| `linux_amd64` | ✓ | ✓ |
| `linux_amd64_musl` | ✓ | ✓ |
| `linux_arm64` | ✓ | ✓ |
| `linux_arm64_musl` | ✓ | ✓ |
| `darwin_amd64` | ✓ | ✓ |
| `darwin_arm64` | ✓ | ✓ |
| `windows_amd64` | ✓ | ✓ |
| `windows_arm64` | ✓ | ✓ |

Цикл «патч → откат» проверен с побайтовым совпадением sha256 на всех
восьми сборках обеих версий.

`1.6.4` (`linux_amd64`, сборка на этой машине) проверена отдельно: база
`runtime.text` найдена как `0xa222080` (`foff + 0x80`), обе старые площадки
(`x64_s1`, `x64_s2`) находятся по имени символа, патчер сообщает, что они уже
пропатчены. Остальные архитектуры 1.6.4 не проверялись.

## Лицензия

MIT. См. [LICENSE](LICENSE).
