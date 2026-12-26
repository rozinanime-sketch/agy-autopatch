#!/usr/bin/env python3
"""Tactical dark Tkinter GUI launcher for agroute (EN / RU / ZH)."""

from __future__ import annotations

import json
import locale
import os
import shutil
import subprocess
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, scrolledtext

SCRIPT_DIR = Path(__file__).resolve().parent
CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "agroute"
TOKEN_FILE = CONFIG_DIR / "token.txt"
ROUTES_FILE = CONFIG_DIR / "routes.txt"

STRINGS: dict[str, dict[str, str]] = {
    "en": {
        "window_title": "agroute — Route Terminal",
        "eyebrow": "AGROUTE  //  ROUTE MODULE",
        "title": "AGROUTE TERMINAL",
        "subtitle": "Automated region verification, relay failover & one-click agy launch.",
        "state_standby": "STANDBY",
        "state_online": "ONLINE",
        "state_alert": "ALERT",
        "state_scan": "SCANNING",
        "status_ready": "All systems nominal. Ready to verify route and deploy agy.",
        "status_need_setup": "Initialization required. Click [SETUP WORKER] to configure.",
        "status_checking": "Scanning candidate routes against official region allowlist…",
        "status_ok": "LINK ESTABLISHED: {route}\nREGION: {loc}  ·  LATENCY: {ms} ms",
        "status_fail": "No authorized route responded within the region policy.",
        "btn_check": "CHECK ROUTE",
        "btn_launch": "DEPLOY AGY",
        "btn_ide": "LAUNCH IDE",
        "btn_setup": "SETUP WORKER",
        "btn_clear": "CLEAR",
        "btn_quit": "EXIT",
        "ide_missing": "Antigravity IDE was not found in PATH or ~/.local/bin.",
        "ide_launched": "Antigravity IDE launched via agroute tunnel.",
        "chip_bin": "BINARY",
        "chip_cfg": "ROUTES",
        "chip_tok": "TOKEN",
        "ok_tag": "READY",
        "miss_tag": "MISSING",
        "log_header": "TELEMETRY LOG",
        "no_term": "Could not find a terminal emulator.\nRun manually:\n{cmd}",
        "launched": "Session dispatched to terminal window.",
        "note": "EXPERIMENTAL  ·  LINUX/ANDROID FAKE DECOY  ·  KEEP WORKER URL PRIVATE",
    },
    "ru": {
        "window_title": "agroute — Терминал маршрутов",
        "eyebrow": "AGROUTE  //  МОДУЛЬ МАРШРУТОВ",
        "title": "AGROUTE TERMINAL",
        "subtitle": "Проверка страны, автоподбор маршрута и запуск agy в один клик.",
        "state_standby": "ГОТОВ",
        "state_online": "В СЕТИ",
        "state_alert": "ВНИМАНИЕ",
        "state_scan": "ПРОВЕРКА",
        "status_ready": "Все модули в норме. Можно проверять маршрут и запускать agy.",
        "status_need_setup": "Требуется первичная настройка. Нажми «НАСТРОИТЬ ВОРКЕР».",
        "status_checking": "Проверяю маршруты по официальному списку регионов…",
        "status_ok": "КАНАЛ УСТАНОВЛЕН: {route}\nРЕГИОН: {loc}  ·  ЗАДЕРЖКА: {ms} мс",
        "status_fail": "Подходящий маршрут из списка не найден.",
        "btn_check": "ПРОВЕРИТЬ МАРШРУТ",
        "btn_launch": "ЗАПУСТИТЬ AGY",
        "btn_ide": "ЗАПУСТИТЬ IDE",
        "btn_setup": "НАСТРОИТЬ ВОРКЕР",
        "btn_clear": "ОЧИСТИТЬ",
        "btn_quit": "ВЫХОД",
        "ide_missing": "Antigravity IDE не найдена в PATH или ~/.local/bin.",
        "ide_launched": "Antigravity IDE запущена через туннель agroute.",
        "chip_bin": "БИНАРНИК",
        "chip_cfg": "МАРШРУТЫ",
        "chip_tok": "ТОКЕН",
        "ok_tag": "ГОТОВ",
        "miss_tag": "НЕТ",
        "log_header": "ЖУРНАЛ ТЕЛЕМЕТРИИ",
        "no_term": "Не найден эмулятор терминала.\nЗапусти вручную:\n{cmd}",
        "launched": "Команда отправлена в новое окно терминала.",
        "note": "ЭКСПЕРИМЕНТ  ·  LINUX/ANDROID FAKE  ·  НЕ ДЕЛИСЬ ССЫЛКОЙ НА ВОРКЕР",
    },
    "zh": {
        "window_title": "agroute — 路由终端",
        "eyebrow": "AGROUTE  //  路由模块",
        "title": "AGROUTE TERMINAL",
        "subtitle": "一键地区校验、自动故障转移与 agy 启动。",
        "state_standby": "待命",
        "state_online": "在线",
        "state_alert": "警报",
        "state_scan": "扫描中",
        "status_ready": "系统就绪，可执行路由检测或启动 agy。",
        "status_need_setup": "需要初始化，请点击「配置 WORKER」。",
        "status_checking": "正在按官方允许列表检测候选路由…",
        "status_ok": "链路已建立: {route}\n地区: {loc}  ·  延迟: {ms} ms",
        "status_fail": "未找到符合地区策略的可用路由。",
        "btn_check": "检测路由",
        "btn_launch": "启动 AGY",
        "btn_ide": "启动 IDE",
        "btn_setup": "配置 WORKER",
        "btn_clear": "清空",
        "btn_quit": "退出",
        "ide_missing": "未在 PATH 或 ~/.local/bin 中找到 Antigravity IDE。",
        "ide_launched": "已通过 agroute 隧道启动 Antigravity IDE。",
        "chip_bin": "核心程序",
        "chip_cfg": "路由列表",
        "chip_tok": "访问令牌",
        "ok_tag": "就绪",
        "miss_tag": "缺失",
        "log_header": "遥测日志",
        "no_term": "未找到终端模拟器，请手动运行：\n{cmd}",
        "launched": "已在新终端窗口中打开。",
        "note": "实验性模块  ·  LINUX/ANDROID FAKE  ·  请勿公开 WORKER 地址",
    },
}

# Rhodes Island / PRTS palette
BG = "#0d0f12"
PANEL = "#14181f"
PANEL_ALT = "#1b2029"
BORDER = "#2a313d"
FG = "#eef2f7"
MUTED = "#7e8794"
ORANGE = "#ff6b1a"
ORANGE_HOVER = "#ff853d"
BTN_DARK = "#1f2530"
BTN_DARK_HOVER = "#2a3240"
GREEN = "#22c55e"
RED = "#ef4444"
AMBER = "#f59e0b"
CYAN = "#38bdf8"


def detect_lang() -> str:
    for var in ("AGROUTE_LANG", "LC_ALL", "LC_MESSAGES", "LANG"):
        val = os.environ.get(var, "").lower()
        if val.startswith("ru"):
            return "ru"
        if val.startswith("zh"):
            return "zh"
        if val.startswith("en"):
            return "en"
    loc = (locale.getdefaultlocale()[0] or "").lower()
    if loc.startswith("ru"):
        return "ru"
    if loc.startswith("zh"):
        return "zh"
    return "en"


def find_agroute() -> Path | None:
    local_release = SCRIPT_DIR / "target" / "release" / "agroute"
    if local_release.is_file() and os.access(local_release, os.X_OK):
        return local_release
    which = shutil.which("agroute")
    if which:
        return Path(which)
    fallback = Path.home() / ".local" / "bin" / "agroute"
    if fallback.is_file() and os.access(fallback, os.X_OK):
        return fallback
    return None


def find_ide() -> Path | None:
    for name in ("antigravity-ide", "antigravity"):
        found = shutil.which(name)
        if found:
            return Path(found)
        local = Path.home() / ".local" / "bin" / name
        if local.is_file() and os.access(local, os.X_OK):
            return local
    return None


def find_terminal() -> list[str] | None:
    candidates = [
        ("kitty", ["kitty", "--"]),
        ("alacritty", ["alacritty", "-e"]),
        ("wezterm", ["wezterm", "start", "--"]),
        ("foot", ["foot"]),
        ("gnome-terminal", ["gnome-terminal", "--"]),
        ("konsole", ["konsole", "-e"]),
        ("xfce4-terminal", ["xfce4-terminal", "-x"]),
        ("xterm", ["xterm", "-e"]),
    ]
    for name, prefix in candidates:
        if shutil.which(name):
            return prefix
    return None


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.lang = detect_lang()
        self.geometry("660x500")
        self.minsize(580, 440)
        self.configure(bg=BG)

        self._build_ui()
        self._apply_lang()
        self._refresh_badges()

    def t(self, key: str, **kwargs: object) -> str:
        text = STRINGS[self.lang][key]
        return text.format(**kwargs) if kwargs else text

    def _bind_hover(self, widget: tk.Button, normal: str, hover: str) -> None:
        widget.bind("<Enter>", lambda _e: widget.config(bg=hover) if str(widget["state"]) == "normal" else None)
        widget.bind("<Leave>", lambda _e: widget.config(bg=normal) if str(widget["state"]) == "normal" else None)

    def _make_chip(self, parent: tk.Frame) -> tuple[tk.Frame, tk.Label, tk.Label]:
        box = tk.Frame(parent, bg=PANEL_ALT, highlightbackground=BORDER, highlightthickness=1, padx=10, pady=6)
        lbl_name = tk.Label(box, bg=PANEL_ALT, fg=MUTED, font=("TkFixedFont", 8, "bold"))
        lbl_name.pack(side="left", padx=(0, 8))
        lbl_val = tk.Label(box, bg=PANEL_ALT, fg=GREEN, font=("TkFixedFont", 8, "bold"))
        lbl_val.pack(side="right")
        return box, lbl_name, lbl_val

    def _build_ui(self) -> None:
        # Signature Rhodes Island top accent bar
        tk.Frame(self, bg=ORANGE, height=4).pack(fill="x")

        # Header
        header = tk.Frame(self, bg=BG, padx=22, pady=16)
        header.pack(fill="x")

        eyebrow_row = tk.Frame(header, bg=BG)
        eyebrow_row.pack(fill="x")

        self.lbl_eyebrow = tk.Label(
            eyebrow_row, bg=BG, fg=ORANGE, font=("TkFixedFont", 9, "bold"), anchor="w"
        )
        self.lbl_eyebrow.pack(side="left")

        lang_frame = tk.Frame(eyebrow_row, bg=BG)
        lang_frame.pack(side="right")
        self.lang_buttons: dict[str, tk.Button] = {}
        for code, label in (("en", "EN"), ("ru", "RU"), ("zh", "ZH")):
            btn = tk.Button(
                lang_frame,
                text=label,
                command=lambda c=code: self._set_lang(c),
                relief="flat",
                bd=0,
                padx=8,
                pady=2,
                cursor="hand2",
                font=("TkFixedFont", 8, "bold"),
                highlightthickness=1,
            )
            btn.pack(side="left", padx=2)
            self.lang_buttons[code] = btn

        title_row = tk.Frame(header, bg=BG)
        title_row.pack(fill="x", pady=(6, 0))

        self.lbl_title = tk.Label(
            title_row, bg=BG, fg=FG, font=("TkDefaultFont", 16, "bold"), anchor="w"
        )
        self.lbl_title.pack(side="left")

        self.lbl_state_pill = tk.Label(
            title_row,
            bg=PANEL_ALT,
            fg=GREEN,
            font=("TkFixedFont", 8, "bold"),
            padx=10,
            pady=3,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        self.lbl_state_pill.pack(side="right", pady=2)

        self.lbl_subtitle = tk.Label(
            header, bg=BG, fg=MUTED, font=("TkDefaultFont", 9), anchor="w"
        )
        self.lbl_subtitle.pack(fill="x", pady=(4, 0))

        # Status Card with crisp left orange stripe
        card_outer = tk.Frame(self, bg=PANEL, highlightbackground=BORDER, highlightthickness=1)
        card_outer.pack(fill="x", padx=22)

        self.status_stripe = tk.Frame(card_outer, bg=ORANGE, width=4)
        self.status_stripe.pack(side="left", fill="y")

        card = tk.Frame(card_outer, bg=PANEL, padx=16, pady=14)
        card.pack(side="left", fill="both", expand=True)

        self.lbl_status = tk.Label(
            card,
            bg=PANEL,
            fg=FG,
            font=("TkFixedFont", 10, "bold"),
            anchor="w",
            justify="left",
            wraplength=560,
        )
        self.lbl_status.pack(fill="x")

        chips = tk.Frame(card, bg=PANEL)
        chips.pack(fill="x", pady=(12, 0))
        self.chip_bin_box, self.chip_bin_lbl, self.chip_bin_val = self._make_chip(chips)
        self.chip_bin_box.pack(side="left", padx=(0, 8))
        self.chip_cfg_box, self.chip_cfg_lbl, self.chip_cfg_val = self._make_chip(chips)
        self.chip_cfg_box.pack(side="left", padx=(0, 8))
        self.chip_tok_box, self.chip_tok_lbl, self.chip_tok_val = self._make_chip(chips)
        self.chip_tok_box.pack(side="left")

        # Action Buttons (2x2 clean tactical grid)
        btn_row = tk.Frame(self, bg=BG, padx=22, pady=14)
        btn_row.pack(fill="x")
        btn_row.columnconfigure(0, weight=1, uniform="btns")
        btn_row.columnconfigure(1, weight=1, uniform="btns")

        self.btn_launch = tk.Button(
            btn_row,
            command=self._launch_agy,
            bg=ORANGE,
            fg="#0d0f12",
            activebackground=ORANGE_HOVER,
            activeforeground="#0d0f12",
            relief="flat",
            bd=0,
            padx=18,
            pady=11,
            font=("TkFixedFont", 10, "bold"),
            cursor="hand2",
        )
        self.btn_launch.grid(row=0, column=0, sticky="ew", padx=(0, 6), pady=(0, 8))
        self._bind_hover(self.btn_launch, ORANGE, ORANGE_HOVER)

        self.btn_ide = tk.Button(
            btn_row,
            command=self._launch_ide,
            bg=BTN_DARK,
            fg=FG,
            activebackground=BTN_DARK_HOVER,
            activeforeground=FG,
            highlightbackground=ORANGE,
            highlightthickness=1,
            relief="flat",
            bd=0,
            padx=18,
            pady=11,
            font=("TkFixedFont", 10, "bold"),
            cursor="hand2",
        )
        self.btn_ide.grid(row=0, column=1, sticky="ew", padx=(6, 0), pady=(0, 8))
        self._bind_hover(self.btn_ide, BTN_DARK, BTN_DARK_HOVER)

        self.btn_check = tk.Button(
            btn_row,
            command=self._check_route,
            bg=BTN_DARK,
            fg=FG,
            activebackground=BTN_DARK_HOVER,
            activeforeground=FG,
            highlightbackground=BORDER,
            highlightthickness=1,
            relief="flat",
            bd=0,
            padx=16,
            pady=10,
            font=("TkFixedFont", 9, "bold"),
            cursor="hand2",
        )
        self.btn_check.grid(row=1, column=0, sticky="ew", padx=(0, 6))
        self._bind_hover(self.btn_check, BTN_DARK, BTN_DARK_HOVER)

        self.btn_setup = tk.Button(
            btn_row,
            command=self._run_setup,
            bg=BTN_DARK,
            fg=FG,
            activebackground=BTN_DARK_HOVER,
            activeforeground=FG,
            highlightbackground=BORDER,
            highlightthickness=1,
            relief="flat",
            bd=0,
            padx=16,
            pady=10,
            font=("TkFixedFont", 9, "bold"),
            cursor="hand2",
        )
        self.btn_setup.grid(row=1, column=1, sticky="ew", padx=(6, 0))
        self._bind_hover(self.btn_setup, BTN_DARK, BTN_DARK_HOVER)

        # Telemetry Log
        log_wrap = tk.Frame(self, bg=BG, padx=22)
        log_wrap.pack(fill="both", expand=True)

        log_head = tk.Frame(log_wrap, bg=BG)
        log_head.pack(fill="x", pady=(0, 5))

        self.lbl_log = tk.Label(
            log_head, bg=BG, fg=MUTED, font=("TkFixedFont", 8, "bold"), anchor="w"
        )
        self.lbl_log.pack(side="left")

        self.btn_clear = tk.Button(
            log_head,
            command=self._clear_log,
            bg=BG,
            fg=MUTED,
            activebackground=PANEL_ALT,
            activeforeground=FG,
            relief="flat",
            bd=0,
            padx=6,
            pady=1,
            cursor="hand2",
            font=("TkFixedFont", 8),
        )
        self.btn_clear.pack(side="right")

        log_border = tk.Frame(log_wrap, bg=BORDER, padx=1, pady=1)
        log_border.pack(fill="both", expand=True)

        self.txt_log = scrolledtext.ScrolledText(
            log_border,
            bg=PANEL,
            fg="#c9d2de",
            insertbackground=ORANGE,
            relief="flat",
            bd=0,
            padx=10,
            pady=8,
            height=9,
            font=("TkFixedFont", 9),
            state="disabled",
            wrap="word",
        )
        self.txt_log.pack(fill="both", expand=True)

        # Footer
        tk.Frame(self, bg=BORDER, height=1).pack(fill="x", padx=22, pady=(12, 0))
        footer = tk.Frame(self, bg=BG, padx=22, pady=10)
        footer.pack(fill="x")

        self.lbl_note = tk.Label(
            footer, bg=BG, fg=MUTED, font=("TkFixedFont", 7), anchor="w"
        )
        self.lbl_note.pack(side="left")

        self.btn_quit = tk.Button(
            footer,
            command=self.destroy,
            bg=BG,
            fg=MUTED,
            activebackground=PANEL_ALT,
            activeforeground=ORANGE,
            relief="flat",
            bd=0,
            padx=10,
            pady=3,
            cursor="hand2",
            font=("TkFixedFont", 8, "bold"),
        )
        self.btn_quit.pack(side="right")

    def _set_state_pill(self, key: str, color: str) -> None:
        self.lbl_state_pill.config(text=f"● {self.t(key)}", fg=color, highlightbackground=color)
        self.status_stripe.config(bg=color)

    def _set_lang(self, code: str) -> None:
        self.lang = code
        self._apply_lang()
        self._refresh_badges()

    def _apply_lang(self) -> None:
        self.title(self.t("window_title"))
        self.lbl_eyebrow.config(text=self.t("eyebrow"))
        self.lbl_title.config(text=self.t("title"))
        self.lbl_subtitle.config(text=self.t("subtitle"))
        self.btn_launch.config(text=f"▸ {self.t('btn_launch')}")
        self.btn_ide.config(text=f"▸ {self.t('btn_ide')}")
        self.btn_check.config(text=self.t("btn_check"))
        self.btn_setup.config(text=self.t("btn_setup"))
        self.btn_clear.config(text=self.t("btn_clear"))
        self.lbl_log.config(text=f"// {self.t('log_header')}")
        self.lbl_note.config(text=self.t("note"))
        self.btn_quit.config(text=self.t("btn_quit"))
        self.chip_bin_lbl.config(text=self.t("chip_bin"))
        self.chip_cfg_lbl.config(text=self.t("chip_cfg"))
        self.chip_tok_lbl.config(text=self.t("chip_tok"))
        for code, btn in self.lang_buttons.items():
            if code == self.lang:
                btn.config(bg=ORANGE, fg="#0d0f12", highlightbackground=ORANGE)
            else:
                btn.config(bg=PANEL_ALT, fg=MUTED, highlightbackground=BORDER)

    def _refresh_badges(self) -> None:
        has_bin = find_agroute() is not None
        has_cfg = ROUTES_FILE.is_file() and ROUTES_FILE.stat().st_size > 0
        has_tok = TOKEN_FILE.is_file() and TOKEN_FILE.stat().st_size > 0

        self.chip_bin_val.config(text=f"● {self.t('ok_tag' if has_bin else 'miss_tag')}", fg=GREEN if has_bin else AMBER)
        self.chip_cfg_val.config(text=f"● {self.t('ok_tag' if has_cfg else 'miss_tag')}", fg=GREEN if has_cfg else AMBER)
        self.chip_tok_val.config(text=f"● {self.t('ok_tag' if has_tok else 'miss_tag')}", fg=GREEN if has_tok else AMBER)

        if has_bin and has_cfg:
            self.lbl_status.config(text=self.t("status_ready"), fg=FG)
            self._set_state_pill("state_standby", GREEN)
        else:
            self.lbl_status.config(text=self.t("status_need_setup"), fg=AMBER)
            self._set_state_pill("state_alert", AMBER)

    def _clear_log(self) -> None:
        self.txt_log.config(state="normal")
        self.txt_log.delete("1.0", "end")
        self.txt_log.config(state="disabled")

    def _append_log(self, text: str) -> None:
        self.txt_log.config(state="normal")
        self.txt_log.insert("end", text.rstrip() + "\n")
        self.txt_log.see("end")
        self.txt_log.config(state="disabled")

    def _check_route(self) -> None:
        agroute = find_agroute()
        if not agroute:
            self._refresh_badges()
            return
        self.btn_check.config(state="disabled")
        self.lbl_status.config(text=self.t("status_checking"), fg=CYAN)
        self._set_state_pill("state_scan", CYAN)

        def worker() -> None:
            env = os.environ.copy()
            # token.txt (written by setup.sh) takes precedence over stale env vars.
            if TOKEN_FILE.is_file() and TOKEN_FILE.stat().st_size > 0:
                env["AGROUTE_RELAY_TOKEN"] = TOKEN_FILE.read_text(encoding="utf-8").strip()
            cmd = [str(agroute), "--lang", self.lang, "--json"]
            if ROUTES_FILE.is_file():
                cmd += ["--routes", str(ROUTES_FILE)]
            try:
                proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=45)
                data = json.loads(proc.stdout.strip() or "{}")
            except Exception as exc:
                self.after(0, lambda e=exc: self._finish_check_error(str(e)))
                return
            self.after(0, lambda d=data: self._finish_check(d))

        threading.Thread(target=worker, daemon=True).start()

    def _finish_check_error(self, msg: str) -> None:
        self.btn_check.config(state="normal")
        self.lbl_status.config(text=self.t("status_fail"), fg=RED)
        self._set_state_pill("state_alert", RED)
        self._append_log(f"[ERR] {msg}")

    def _finish_check(self, data: dict) -> None:
        self.btn_check.config(state="normal")
        sel = data.get("selected")
        if data.get("ok") and sel:
            self.lbl_status.config(
                text=self.t(
                    "status_ok",
                    route=sel.get("route", ""),
                    loc=sel.get("loc", ""),
                    ms=sel.get("latency_ms", 0),
                ),
                fg=GREEN,
            )
            self._set_state_pill("state_online", GREEN)
            self._append_log(f"[OK]  {sel.get('route')}  ({sel.get('loc')} / {sel.get('colo')}, {sel.get('latency_ms')} ms)")
        else:
            self.lbl_status.config(text=self.t("status_fail"), fg=RED)
            self._set_state_pill("state_alert", RED)
            for a in data.get("attempts", []):
                self._append_log(f"[--]  {a.get('route')} -> {a.get('verdict')} ({a.get('loc') or '-'})")

    def _open_in_terminal(self, script_path: Path) -> None:
        term = find_terminal()
        if not term:
            messagebox.showinfo(self.t("window_title"), self.t("no_term", cmd=str(script_path)))
            return
        try:
            subprocess.Popen(term + [str(script_path)])
            self._append_log(f"[SYS] {self.t('launched')}")
        except Exception as exc:
            self._append_log(f"[ERR] {exc}")

    def _launch_agy(self) -> None:
        runner = SCRIPT_DIR / "agroute-run.sh"
        if not runner.is_file():
            runner = Path.home() / ".local" / "bin" / "agroute-run"
        self._open_in_terminal(runner)

    def _launch_ide(self) -> None:
        ide = find_ide()
        if not ide:
            messagebox.showinfo(self.t("window_title"), self.t("ide_missing"))
            return
        runner = SCRIPT_DIR / "agroute-run.sh"
        if not runner.is_file():
            runner = Path.home() / ".local" / "bin" / "agroute-run"
        try:
            subprocess.Popen(
                [str(runner), "--", str(ide)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            self._append_log(f"[SYS] {self.t('ide_launched')}")
        except Exception as exc:
            self._append_log(f"[ERR] {exc}")

    def _run_setup(self) -> None:
        self._open_in_terminal(SCRIPT_DIR / "setup.sh")


def main() -> None:
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
