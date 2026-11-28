#!/bin/sh
# install.sh — установка agpatch и автопатча для Antigravity CLI (agy).
#
# Linux:   systemd --user (path-юнит ловит обновление, timer — страховка)
# macOS:   launchd (WatchPaths на бинарник)
#
# Использование:
#   ./install.sh              установить
#   ./install.sh --uninstall  удалить
set -eu

PREFIX="${PREFIX:-$HOME/.local}"
BIN="$PREFIX/bin"
PATCHER="$BIN/agpatch"
SYSTEMD="$HOME/.config/systemd/user"
LAUNCHD="$HOME/Library/LaunchAgents"
LABEL="io.github.agpatch"
SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

say() { printf '%s\n' "$*"; }
die() { printf 'ошибка: %s\n' "$*" >&2; exit 1; }

uninstall_linux() {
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
        esac
        say "agpatch удалён из $PATCHER"
        exit 0
        ;;
esac

[ -f "$SELF_DIR/agpatch.py" ] || die "рядом нет agpatch.py — запускайте из каталога репозитория"
command -v python3 >/dev/null 2>&1 || die "нужен python3"

mkdir -p "$BIN"
install -m 755 "$SELF_DIR/agpatch.py" "$PATCHER"
say "установлен патчер: $PATCHER"

# Проверяем, что патчер видит бинарник и находит обе площадки.
if ! "$PATCHER" --check; then
    say ""
    say "Патчер не нашёл площадки в вашем билде. Это значит, что Google"
    say "изменил код и нужна новая сигнатура (см. README, раздел «Новая версия»)."
    say "Автопатч НЕ установлен, чтобы не трогать бинарник наугад."
    exit 1
fi

case "$(uname -s)" in
    Linux)
        command -v systemctl >/dev/null 2>&1 || die "нет systemctl — настройте автозапуск вручную: $PATCHER --quiet"
        mkdir -p "$SYSTEMD"
        cat > "$SYSTEMD/agpatch.service" <<EOF
[Unit]
Description=Патч проверок региона в Antigravity CLI (agy)
Documentation=file:$PATCHER

[Service]
Type=oneshot
ExecStart=$PATCHER --quiet
Nice=10
IOSchedulingClass=idle
EOF
        cat > "$SYSTEMD/agpatch.path" <<EOF
[Unit]
Description=Следить за обновлением бинарника agy и перепатчивать

[Path]
PathChanged=%h/.local/bin/agy
PathModified=%h/.local/bin/agy
Unit=agpatch.service

[Install]
WantedBy=default.target
EOF
        cat > "$SYSTEMD/agpatch.timer" <<EOF
[Unit]
Description=Периодическая проверка патча agy (страховка для path-юнита)

[Timer]
OnBootSec=2min
OnUnitActiveSec=10min
AccuracySec=1min
Unit=agpatch.service

[Install]
WantedBy=timers.target
EOF
        systemctl --user daemon-reload
        systemctl --user enable --now agpatch.path agpatch.timer
        say "systemd: agpatch.path + agpatch.timer включены"
        say "проверить: systemctl --user status agpatch.service"
        ;;
    Darwin)
        # launchd не умеет следить за изменением файла так же дёшево, как
        # systemd, поэтому WatchPaths + периодический StartInterval.
        mkdir -p "$LAUNCHD"
        cat > "$LAUNCHD/$LABEL.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>$LABEL</string>
    <key>ProgramArguments</key>
    <array><string>$PATCHER</string><string>--quiet</string></array>
    <key>WatchPaths</key>
    <array><string>$HOME/.local/bin/agy</string></array>
    <key>StartInterval</key><integer>600</integer>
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
    *)
        say "Автозапуск для $(uname -s) не настроен — запускайте вручную: $PATCHER --quiet"
        ;;
esac

say ""
say "Готово. Проверка: $PATCHER --check"
