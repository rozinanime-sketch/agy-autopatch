#!/usr/bin/env bash
# Простой запуск agy (или любой другой команды) через agroute.
#
# Использование:
#   agroute-run                # запустит agy
#   agroute-run --version      # передаст аргументы в agy
#   agroute-run -- curl ...    # запустит другую команду
set -euo pipefail

CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/agroute"
TOKEN_FILE="$CONFIG_DIR/token.txt"
ROUTES_FILE="$CONFIG_DIR/routes.txt"

# Файл token.txt (созданный setup.sh) имеет приоритет над старой переменной окружения.
if [[ -s "$TOKEN_FILE" ]]; then
    AGROUTE_RELAY_TOKEN="$(tr -d '\r\n' < "$TOKEN_FILE")"
    export AGROUTE_RELAY_TOKEN
elif [[ -z "${AGROUTE_RELAY_TOKEN:-}" ]]; then
    echo "✗ Не найден токен: $TOKEN_FILE"
    echo "  Сначала запусти ./setup.sh в папке agroute."
    exit 1
fi

if [[ ! -s "$ROUTES_FILE" ]]; then
    echo "✗ Не найден список маршрутов: $ROUTES_FILE"
    echo "  Сначала запусти ./setup.sh в папке agroute."
    exit 1
fi

export AGROUTE_FAKE="${AGROUTE_FAKE:-1}"
export AGROUTE_FAKE_SNI="${AGROUTE_FAKE_SNI:-www.google.com}"
export AGROUTE_FAKE_TTL="${AGROUTE_FAKE_TTL:-12}"

AGROUTE_BIN="$(command -v agroute || echo "$HOME/.local/bin/agroute")"
DENY_COUNTRIES="${AGROUTE_DENY:-RU,BY,CN,HK,MO,IR,KP,SY,CU,AF,MM}"

if [[ "${1:-}" == "--" ]]; then
    shift
    exec "$AGROUTE_BIN" --routes "$ROUTES_FILE" --deny "$DENY_COUNTRIES" --run -- "$@"
fi

AGY_BIN="$(command -v agy || echo "$HOME/.local/bin/agy")"
exec "$AGROUTE_BIN" --routes "$ROUTES_FILE" --deny "$DENY_COUNTRIES" --run -- "$AGY_BIN" "$@"
