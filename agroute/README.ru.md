# agroute (экспериментальный модуль для `agy`)

[English](README.md) · **Русский** · [中文](README.zh.md)

Лёгкий модуль на Rust рядом с `agpatch.py`, который:
1. проверяет страну выхода по списку маршрутов (официальный белый список на **222 кода ISO 3166-1 alpha-2**, общий для `antigravity.google/docs/faq` и `ai.google.dev/gemini-api/docs/available-regions`);
2. сразу отбрасывает неподходящие маршруты (`RU`, `BY`, `CN`, `HK`, `MO`, `IR`, `KP`, `SY`, `CU`, `AF`, `MM` и любые страны вне списка);
3. поднимает локальный HTTP `CONNECT` → WebSocket туннель до **вашего личного** Cloudflare Worker (внутри `Durable Object` с подсказкой региона `enam` / `weur`);
4. на Linux/Android умеет обходить заморозку Cloudflare на ТСПУ встроенной `fake`-приманкой без `root`;
5. имеет простое GUI-окно на Tkinter (`agroute-gui.py`, языки **EN / RU / ZH**).

> **Важно прочитать до запуска**
> - **Это экспериментальный модуль, а не гарантия «навсегда».** Результат сильно **зависит от вашего провайдера**, региона и текущих правил ТСПУ.
> - **Политика Cloudflare (ToS):** Cloudflare запрещает использовать Workers как прокси/VPN/обход гео-блокировок. Деплойте только **свой личный** воркер, никому не передавайте ссылку `*.workers.dev` и токен — делайте это на свой страх и риск.
> - **`locationHint` (`enam` / `weur`) — это *best-effort***, а не жёсткий контракт Cloudflare.
> - **Не вшивайте чужие бесплатные прокси:** сторонние прокси могут логировать метаданные и ваш IP.

---

## Как это работает (простыми словами)

```text
agy / Antigravity IDE → 127.0.0.1:<порт> (agroute)
                        → [на Linux: fake ClientHello на :8443]
                        → wss://<ваш-воркер>.workers.dev:8443/apiws
                        → Cloudflare Durable Object (locationHint: enam / weur)
                        → Google API (только белый список хостов на порту 443)
```

1. Сначала `agroute` проверяет эндпоинт `/trace` на воркере и смотрит **реальный внешний GeoIP** (`ipinfo.io` / `api.country.is`), а не `client_loc`.
2. Если страна не входит в официальный белый список — маршрут сразу обрывается и проверяется следующий Anycast IP из `routes.txt`.
3. На первом подходящем маршруте поднимается локальный прокси `127.0.0.1:<порт>` и выставляется `HTTPS_PROXY` для запускаемой программы.
4. **Безопасность воркера:**
   - `/apiws` работает **только** при заданном секрете `RELAY_TOKEN` (без него отвечает `403`, с неверным — `404`);
   - разрешён **только** узкий белый список хостов (`google.com`, `googleapis.com`, `gstatic.com`, `googleusercontent.com`, `ipinfo.io`, `api.country.is`, `www.cloudflare.com`) и **только порт `443`** — воркер не является открытым прокси.

---

## Быстрый старт

### Вариант 1 — через окно (Tkinter GUI)

```sh
python3 agroute/agroute-gui.py
```

1. Нажмите **«Настроить воркер»** (откроется терминал, выполнит `setup.sh`, попросит войти в бесплатный Cloudflare в браузере).
2. Нажмите **«Проверить маршрут»**.
3. Нажмите **«Запустить agy»** (или **«Запустить IDE»**).

Переключатель языка **EN / RU / ZH** — в правом верхнем углу.

### Вариант 2 — из терминала

```sh
cd agroute
./setup.sh      # поставит готовый бинарник (или соберёт), создаст token.txt и задеплоит воркер
agroute-run     # запустит agy через туннель
```

Другие примеры:
```sh
agroute-run -- antigravity-ide
agroute-run -- curl -sS https://ipinfo.io/json
agroute --check
agroute --json
agroute --lang en --help
```

### Что нужно для `./setup.sh`
- `npx` (Node.js)
- `curl`, `openssl`
- `cargo` (Rust 1.88+) — **только при сборке из исходников** (в релизных архивах готовый бинарник уже есть)
- Бесплатный аккаунт Cloudflare (карта не нужна).

---

## Платформы и работа с `zapret`

### Linux / Android
- Встроенная `fake`-приманка (`AGROUTE_FAKE=1`) работает **без root** (`mmap` + `vmsplice` + `splice` + `IP_TTL` + `TCP_MD5SIG`).
- В `tunnel.rs` делаются до 3 попыток: **1–2 попытки с `fake`**, **3-я попытка — обычный TLS без `fake`** (выручает, если уже включён VPN или сеть чистая).

### Windows и сторонние DPI-утилиты (`zapret`, `zapret2`, `GoodbyeDPI`)
Встроенный `fake.rs` работает только на Linux/Android. На Windows (или на Linux-провайдере, где `fake` не подходит):
1. Запустите рядом **`zapret`**, **`zapret2`** (`v1.0.9+`) или **`GoodbyeDPI`**.
2. Запускайте `agroute` с `AGROUTE_FAKE=0`:
   ```sh
   AGROUTE_FAKE=0 agroute --routes ... --run -- agy
   ```

> Готовые архивы `agroute-linux-x86_64.tar.gz` и `agroute-windows-x86_64.zip` прикладываются в GitHub Releases. Встроенный `WinDivert` для Windows пока не добавлен.

---

## Файлы конфигурации (`~/.config/agroute/`)

| Файл | Назначение |
|---|---|
| `routes.txt` | Список маршрутов (по одному на строку, `#` — комментарии): `direct`, `http://...`, `socks5h://...`, `wss://<worker>.workers.dev:8443/apiws@<edge_ip>` |
| `token.txt` | Секрет `RELAY_TOKEN` (права `600`, создаётся `setup.sh`). **Имеет приоритет** над старой переменной `AGROUTE_RELAY_TOKEN`. |
| `pin.txt` | Необязательно: жёстко закреплённый маршрут (если у вас много прокси) |

---

## Переменные окружения

| Переменная | По умолчанию | Описание |
|---|---|---|
| `AGROUTE_RELAY_TOKEN` | из `token.txt` | Секрет воркера |
| `AGROUTE_FAKE` | `1` (в `agroute-run`) | Включить/выключить Linux `fake`-приманку (`1` / `0`) |
| `AGROUTE_FAKE_SNI` | `www.google.com` | Имя SNI в приманке |
| `AGROUTE_FAKE_TTL` | `12` | TTL приманки (попробуйте `6`–`16` под своего провайдера) |
| `AGROUTE_DENY` | `RU,BY,CN,HK,MO,IR,KP,SY,CU,AF,MM` | Дополнительно исключённые коды стран |
| `AGROUTE_LANG` | авто (`LC_ALL`/`LANG`) | Язык вывода: `en`, `ru`, `zh` |
| `AGROUTE_VERBOSE` | `0` | `1` — подробные логи соединений в `stderr` |

---

## Лимиты Cloudflare Free (Durable Objects)

Сброс каждый день в **00:00 UTC**:
- **Запросы:** **100 000 / сутки** (включая HTTP-запросы **и сообщения WebSocket**).
- **Время работы (Duration):** **13 000 GB-s / сутки** (~28 часов активного времени на 128 МБ isolate).
- **SQLite-хранилище:** 5 ГБ (**мы храним 0 байт** — нужно только для бесплатного тарифа Durable Objects).

---

## FAQ (частые вопросы)

**Зачем в `wrangler.toml` указан SQLite (`new_sqlite_classes`)?**
Мы **ничего** не храним в базе (0 таблиц, 0 байт). На бесплатном тарифе Cloudflare создавать `Durable Object` разрешено только с SQLite-бэкендом — мы используем его исключительно ради `locationHint` (`enam` / `weur`).

**Почему все маршруты возвращают `INVALID_TRACE (-)`?**
Чаще всего не совпал `RELAY_TOKEN` между воркером и `~/.config/agroute/token.txt` (воркер отвечает `404`).

**Почему появляется `502 Bad Gateway`?**
Провайдер/ТСПУ мог заморозить попытку открытия WS-туннеля. Попробуйте `AGROUTE_VERBOSE=1`, другой `AGROUTE_FAKE_TTL` (`6`–`16`) / `AGROUTE_FAKE_SNI`, либо `zapret`/`zapret2` с `AGROUTE_FAKE=0`.

**Почему `400: User location is not supported`?**
Убедитесь, что задеплоен актуальный `worker/worker.js` с `RegionDO` (`locationHint: "enam"` / `"weur"`), а не обычный Worker без `Durable Object`.

**Почему в `AGROUTE_VERBOSE=1` есть `403` на `github.com` или `auto-updater`?**
Это нормально: белый список воркера разрешает только нужные Google-хосты.

**Видит ли воркер мои сообщения или пароль?**
Нет: `agy` шифрует TLS напрямую до серверов Google внутри TCP-потока. Воркер перекладывает только зашифрованные байты.

---

## Сборка и тесты

```sh
cd agroute
cargo test --locked
cargo build --release --locked
```
