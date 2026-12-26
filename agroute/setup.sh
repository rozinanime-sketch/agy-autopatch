#!/usr/bin/env bash
# Простая установка и настройка agroute + личного Cloudflare Worker.
# Никаких чужих прокси, никакого ручного копирования токенов.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WORKER_DIR="$SCRIPT_DIR/worker"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/agroute"
BIN_DIR="$HOME/.local/bin"
TOKEN_FILE="$CONFIG_DIR/token.txt"
ROUTES_FILE="$CONFIG_DIR/routes.txt"

# Проверенные Anycast IP Cloudflare на порту 8443.
DEFAULT_EDGE_IPS=(
    "104.18.32.7"
    "104.21.1.1"
    "104.17.3.1"
    "172.64.155.209"
    "162.159.135.42"
    "188.114.96.1"
)

echo "=== Установка agroute ==="

REQ_CMDS=(npx curl openssl)
if [[ ! -x "$SCRIPT_DIR/agroute" ]]; then
    REQ_CMDS=(cargo "${REQ_CMDS[@]}")
fi
for cmd in "${REQ_CMDS[@]}"; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "✗ Не найдена программа: $cmd"
        echo "  Установи её и запусти ./setup.sh ещё раз."
        exit 1
    fi
done

mkdir -p "$BIN_DIR" "$CONFIG_DIR"
if [[ -x "$SCRIPT_DIR/agroute" ]]; then
    echo "→ 1/5 Использую готовый бинарник agroute…"
    install -m 755 "$SCRIPT_DIR/agroute" "$BIN_DIR/agroute"
else
    echo "→ 1/5 Собираю agroute (Rust)…"
    (cd "$SCRIPT_DIR" && cargo build --release)
    install -m 755 "$SCRIPT_DIR/target/release/agroute" "$BIN_DIR/agroute"
fi
install -m 755 "$SCRIPT_DIR/agroute-run.sh" "$BIN_DIR/agroute-run"

echo "→ 2/5 Готовлю секретный токен…"
if [[ -s "$TOKEN_FILE" ]]; then
    TOKEN="$(<"$TOKEN_FILE")"
    echo "   Использую уже существующий токен из $TOKEN_FILE"
else
    TOKEN="$(openssl rand -hex 24)"
    umask 077
    printf '%s\n' "$TOKEN" > "$TOKEN_FILE"
    chmod 600 "$TOKEN_FILE"
    echo "   Сгенерирован новый токен: $TOKEN_FILE"
fi

echo "→ 3/5 Вход в Cloudflare (откроется браузер)…"
(cd "$WORKER_DIR" && npx wrangler login)

echo "→ 4/5 Разворачиваю твой личный воркер…"
DEPLOY_OUT="$(cd "$WORKER_DIR" && npx wrangler deploy 2>&1 | tee /dev/stderr)"
WORKER_URL="$(printf '%s\n' "$DEPLOY_OUT" | grep -oE 'https://[a-zA-Z0-9.-]+\.workers\.dev' | head -n 1 || true)"
if [[ -z "$WORKER_URL" ]]; then
    echo "✗ Не удалось автоматически определить адрес воркера из вывода wrangler."
    echo "  Запиши его вручную в $ROUTES_FILE и попробуй ещё раз."
    exit 1
fi
WORKER_HOST="${WORKER_URL#https://}"
WORKER_HOST="${WORKER_HOST%%/*}"
echo "   Воркер готов: https://$WORKER_HOST"

echo "→ 5/5 Загружаю секрет и записываю список маршрутов…"
if ! (cd "$WORKER_DIR" && printf '%s' "$TOKEN" | npx wrangler secret put RELAY_TOKEN); then
    echo "⚠ Не удалось загрузить токен автоматически."
    echo "  Скопируй строку из: cat $TOKEN_FILE"
    echo "  И выполни: cd $WORKER_DIR && npx wrangler secret put RELAY_TOKEN"
fi

{
    echo "# Автоматически создано setup.sh"
    echo "# Воркер: https://$WORKER_HOST"
    for ip in "${DEFAULT_EDGE_IPS[@]}"; do
        echo "wss://$WORKER_HOST:8443/apiws@$ip"
    done
} > "$ROUTES_FILE"

# Ярлык в меню приложений (Linux)
DESKTOP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
if command -v python3 >/dev/null 2>&1 && [[ -f "$SCRIPT_DIR/agroute-gui.py" ]]; then
    mkdir -p "$DESKTOP_DIR"
    cat > "$DESKTOP_DIR/agroute.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=agroute
Comment=Route launcher for agy (experimental)
Exec=python3 "$SCRIPT_DIR/agroute-gui.py"
Terminal=false
Categories=Network;Utility;
EOF
    echo "   Ярлык добавлен в меню приложений: $DESKTOP_DIR/agroute.desktop"
fi

echo
echo "✓ Готово!"
echo "  Конфиг:   $ROUTES_FILE"
echo "  Токен:    $TOKEN_FILE (права 600)"
echo "  Запуск:   agroute-run  (или ярлык «agroute» в меню приложений)"
echo
if [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
    echo "Подсказка: добавь $BIN_DIR в PATH или запускай так:"
    echo "  $BIN_DIR/agroute-run"
fi
