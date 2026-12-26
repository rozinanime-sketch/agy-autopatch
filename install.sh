#!/bin/sh
# install.sh — установка agpatch и автопатча для Antigravity CLI (agy).
#
# Linux:   systemd --user — один запуск при входе + path-юнит на обновление
# macOS:   launchd — RunAtLoad + WatchPaths на бинарник
#
# Использование:
#   ./install.sh                  установить
#   ./install.sh --uninstall      удалить
#   ./install.sh --no-autostart   только патчер, без автозапуска
#
# Установка одной строкой (когда agpatch.py рядом нет, он скачивается):
#   curl -fsSL <raw-ссылка>/install.sh | sh
set -eu

PREFIX="${PREFIX:-$HOME/.local}"
BIN="$PREFIX/bin"
PATCHER="$BIN/agpatch"
SYSTEMD="$HOME/.config/systemd/user"
LAUNCHD="$HOME/Library/LaunchAgents"
LABEL="io.github.agpatch"
SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
AGPATCH_RAW="${AGPATCH_RAW:-https://raw.githubusercontent.com/rozinanime-sketch/agy-autopatch/master/agpatch.py}"

say() { printf '%s\n' "$*"; }
die() { printf 'ошибка: %s\n' "$*" >&2; exit 1; }

uninstall_linux() {
    # agpatch.timer — от старых версий установщика; убираем, если остался.
    for u in agpatch.path agpatch.timer agpatch.service; do
        systemctl --user disable --now "$u" 2>/dev/null || true
    done
    rm -f "$SYSTEMD"/agpatch.path "$SYSTEMD"/agpatch.timer "$SYSTEMD"/agpatch.service
    systemctl --user daemon-reload 2>/dev/null || true
    say "юниты systemd удалены"
}

uninstall_macos() {
    launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || \
        launchctl unload "$LAUNCHD/$LABEL.plist" 2>/dev/null || true
    rm -f "$LAUNCHD/$LABEL.plist"
    say "launchd-агент удалён"
}

case "${1:-}" in
    --uninstall)
        rm -f "$PATCHER"
        case "$(uname -s)" in
            Linux)  uninstall_linux ;;
            Darwin) uninstall_macos ;;
            MINGW*|MSYS*|CYGWIN*|Windows_NT)
                schtasks /Delete /F /TN agpatch >/dev/null 2>&1 || true
                schtasks /Delete /F /TN agpatch-hourly >/dev/null 2>&1 || true
                rm -f "$BIN/agpatch.cmd"
                say "задачи schtasks удалены"
                ;;
        esac
        say "agpatch удалён из $PATCHER"
        exit 0
        ;;
esac

AUTOSTART=1
[ "${1:-}" = "--no-autostart" ] && AUTOSTART=0

command -v python3 >/dev/null 2>&1 || die "нужен python3"
mkdir -p "$BIN"

# Источник патчера: файл рядом со скриптом, иначе скачиваем (режим curl | sh).
if [ -f "$SELF_DIR/agpatch.py" ]; then
    SRC="$SELF_DIR/agpatch.py"
    install -m 755 "$SRC" "$PATCHER"
else
    command -v curl >/dev/null 2>&1 || die "рядом нет agpatch.py и нет curl"
    TMP="$PATCHER.$$.tmp"
    curl -fsSL "$AGPATCH_RAW" -o "$TMP" || { rm -f "$TMP"; die "не удалось скачать $AGPATCH_RAW"; }
    chmod 755 "$TMP"
    mv -f "$TMP" "$PATCHER"
fi
say "установлен патчер: $PATCHER"

# Какие бинарники будут патчиться — те же пути попадают в юниты,
# иначе при нестандартном PREFIX/установке systemd следил бы не за всеми файлами.
AGY_PATHS=$("$PATCHER" --print-paths 2>/dev/null || "$PATCHER" --print-path) || die "не удалось определить путь к agy"
[ -n "$AGY_PATHS" ] || die "не удалось определить путь к agy"
printf '%s\n' "$AGY_PATHS" | while IFS= read -r p; do
    [ -n "$p" ] && say "бинарник agy: $p"
done

# Antigravity IDE — отдельный продукт с собственной проверкой в JavaScript.
# Если IDE не установлена, это не ошибка: юнит просто не будет за ней следить.
IDE_PATH=$("$PATCHER" --print-ide-path 2>/dev/null || true)
if [ -n "$IDE_PATH" ]; then
    say "Antigravity IDE: $IDE_PATH"
else
    say "Antigravity IDE не найдена — патчится только CLI"
fi

# Отдельный language_server (VS Code extension, Antigravity 2.0) — если есть,
# добавляем его в автопатч наравне с agy и IDE.
LS_PATHS=$("$PATCHER" --print-ls-path 2>/dev/null || true)
if [ -n "$LS_PATHS" ]; then
    printf '%s\n' "$LS_PATHS" | while IFS= read -r p; do
        [ -n "$p" ] && say "language_server: $p"
    done
fi

# Проверяем, что патчер видит бинарник и находит обе площадки.
if ! "$PATCHER" --check; then
    say ""
    say "Патчер не нашёл площадки в вашем билде. Это значит, что Google"
    say "изменил код и нужна новая сигнатура (см. README, раздел «Новая версия»)."
    if [ "$AUTOSTART" -eq 1 ]; then
        say "Автопатч НЕ установлен, чтобы не трогать бинарник наугад."
        exit 1
    fi
fi

if [ "$AUTOSTART" -eq 0 ]; then
    say ""
    say "Автозапуск не настраивался (--no-autostart)."
    say "Проверка: $PATCHER --check"
    exit 0
fi

case "$(uname -s)" in
    Linux)
        command -v systemctl >/dev/null 2>&1 || die "нет systemctl — настройте автозапуск вручную: $PATCHER --quiet"
        mkdir -p "$SYSTEMD"
        # Один запуск при входе в систему (WantedBy=default.target) плюс
        # path-юнит, который ловит момент, когда agy обновился. Таймер не нужен:
        # он опрашивал файл каждые 10 минут, хотя изменение и так видно сразу.
        cat > "$SYSTEMD/agpatch.service" <<EOF
[Unit]
Description=Патч проверок региона в Antigravity (CLI, IDE, language_server)
Documentation=file:$PATCHER

[Service]
Type=oneshot
ExecStart=$PATCHER --all --quiet
Nice=10
IOSchedulingClass=idle

[Install]
WantedBy=default.target
EOF
        WATCH_LINES=""
        while IFS= read -r p; do
            [ -n "$p" ] && WATCH_LINES="$WATCH_LINES
PathChanged=$p
PathModified=$p"
        done <<EOF
$AGY_PATHS
$LS_PATHS
$IDE_PATH
EOF
        # Следим за корневыми папками расширений, чтобы обновление language_server
        # в новый версионный каталог (...-1.x.y) тоже запускало agpatch.service.
        for ext_dir in \
            "$HOME/.vscode/extensions" \
            "$HOME/.vscode-oss/extensions" \
            "$HOME/.vscode-insiders/extensions" \
            "$HOME/.cursor/extensions" \
            "$HOME/.windsurf/extensions" \
            "$HOME/.antigravity/extensions"
        do
            [ -d "$ext_dir" ] && WATCH_LINES="$WATCH_LINES
PathChanged=$ext_dir"
        done
        cat > "$SYSTEMD/agpatch.path" <<EOF
[Unit]
Description=Следить за обновлением agy, Antigravity IDE и language_server

[Path]$WATCH_LINES
Unit=agpatch.service

[Install]
WantedBy=default.target
EOF
        # Чистим таймер от прежних установок, иначе он останется активным.
        systemctl --user disable --now agpatch.timer 2>/dev/null || true
        rm -f "$SYSTEMD/agpatch.timer"
        systemctl --user daemon-reload
        systemctl --user enable --now agpatch.service agpatch.path
        say "systemd: agpatch.service (при входе) + agpatch.path (при обновлении)"
        say "проверить: systemctl --user status agpatch.service"
        ;;
    Darwin)
        # WatchPaths срабатывает на изменение бинарника, RunAtLoad — при входе.
        # StartInterval не нужен по той же причине, что и таймер в systemd.
        mkdir -p "$LAUNCHD"
        AGY_WATCH_PLIST=""
        while IFS= read -r p; do
            [ -n "$p" ] && AGY_WATCH_PLIST="$AGY_WATCH_PLIST<string>$p</string>"
        done <<EOF
$AGY_PATHS
$LS_PATHS
EOF
        IDE_WATCH_PLIST=""
        if [ -n "$IDE_PATH" ]; then
            IDE_WATCH_PLIST="<string>$IDE_PATH</string>"
        fi
        cat > "$LAUNCHD/$LABEL.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>$LABEL</string>
    <key>ProgramArguments</key>
    <array><string>$PATCHER</string><string>--all</string><string>--quiet</string></array>
    <key>WatchPaths</key>
    <array>$AGY_WATCH_PLIST$IDE_WATCH_PLIST</array>
    <key>ThrottleInterval</key><integer>10</integer>
    <key>RunAtLoad</key><true/>
    <key>StandardErrorPath</key><string>$HOME/Library/Logs/agpatch.log</string>
</dict>
</plist>
EOF
        launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
        launchctl bootstrap "gui/$(id -u)" "$LAUNCHD/$LABEL.plist"
        say "launchd: агент $LABEL загружен"
        say "macOS переподпишет бинарник автоматически (codesign --sign -)"
        ;;
    MINGW*|MSYS*|CYGWIN*|Windows_NT)
        # Планировщик заданий не запускает файл без расширения, поэтому рядом
        # кладём .cmd-обёртку, которая вызывает тот же патчер через python.
        cat > "$BIN/agpatch.cmd" <<EOF
@echo off
python "$(cygpath -w "$PATCHER")" --all --quiet %*
EOF
        WRAP=$(cygpath -w "$BIN/agpatch.cmd")
        # ONLOGON — при входе пользователя; HOURLY — страховка, потому что
        # аналога systemd path-юнита в Windows без отдельного демона нет
        schtasks /Create /F /TN agpatch /SC ONLOGON /RL LIMITED \
            /TR "\"$WRAP\"" >/dev/null 2>&1 || \
            die "не удалось создать задачу schtasks — запускайте вручную: $PATCHER --quiet"
        schtasks /Create /F /TN agpatch-hourly /SC HOURLY /RL LIMITED \
            /TR "\"$WRAP\"" >/dev/null 2>&1 || true
        say "schtasks: задачи agpatch (при входе) и agpatch-hourly (раз в час)"
        ;;
    *)
        say "Автозапуск для $(uname -s) не настроен — запускайте вручную: $PATCHER --quiet"
        ;;
esac

say ""
say "Готово. Проверка: $PATCHER --check"
