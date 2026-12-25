"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFile } = require("child_process");
const vscode = require("vscode");

let statusBar;
let output;

function findAgpatch() {
  const configured = vscode.workspace
    .getConfiguration("agpatch")
    .get("executablePath", "")
    .trim();
  if (configured && fs.existsSync(configured)) {
    return configured;
  }

  const home = os.homedir();
  const candidates =
    process.platform === "win32"
      ? [
          path.join(process.env.LOCALAPPDATA || "", "Programs", "agpatch", "agpatch.exe"),
          path.join(home, ".local", "bin", "agpatch.exe"),
          "agpatch.exe",
        ]
      : [
          path.join(home, ".local", "bin", "agpatch"),
          "/usr/local/bin/agpatch",
          "/opt/homebrew/bin/agpatch",
          "agpatch",
        ];

  for (const c of candidates) {
    if (!c.includes(path.sep) || fs.existsSync(c)) {
      return c;
    }
  }
  return process.platform === "win32" ? "agpatch.exe" : "agpatch";
}

function runAgpatch(args) {
  return new Promise((resolve) => {
    const exe = findAgpatch();
    execFile(exe, args, { windowsHide: true }, (err, stdout, stderr) => {
      const code = err && typeof err.code === "number" ? err.code : err ? 1 : 0;
      resolve({
        code,
        stdout: stdout || "",
        stderr: stderr || (err && !stdout ? err.message : ""),
      });
    });
  });
}

function applyStatusBarState(broken, unpatched, tooltip) {
  if (broken) {
    statusBar.text = "$(error) agpatch: signature mismatch";
    statusBar.backgroundColor = new vscode.ThemeColor("statusBarItem.errorBackground");
  } else if (unpatched) {
    statusBar.text = "$(shield) agpatch: needs patch";
    statusBar.backgroundColor = new vscode.ThemeColor("statusBarItem.warningBackground");
  } else {
    statusBar.text = "$(check) agpatch: patched";
    statusBar.backgroundColor = undefined;
  }
  statusBar.tooltip = tooltip;
}

async function refreshStatus() {
  let res = await runAgpatch(["--all", "--status", "--json"]);
  let parsed = null;
  if (res.code === 0 && res.stdout.trim().startsWith("[")) {
    try {
      parsed = JSON.parse(res.stdout);
    } catch (_err) {
      parsed = null;
    }
  }

  if (Array.isArray(parsed)) {
    if (parsed.length === 0) {
      statusBar.text = "$(warning) agpatch: no targets";
      statusBar.backgroundColor = new vscode.ThemeColor("statusBarItem.warningBackground");
      statusBar.tooltip = "No Antigravity CLI, IDE, or language_server found.";
      return;
    }
    const states = parsed.map((e) => e.state);
    const hasBroken = states.some((s) => s === "unknown" || s === "ambiguous");
    const hasUnpatched = states.some((s) => s === "stock" || s === "partial");
    const tooltip = parsed
      .map((e) => {
        const watch =
          e.watched === false ? " [not watched]" : e.watched === true ? " [auto]" : "";
        return `${e.kind}: ${e.state}${watch} — ${e.path}`;
      })
      .join("\n");
    applyStatusBarState(hasBroken, hasUnpatched, tooltip);
    return;
  }

  // Fallback for older agpatch binaries without --json
  res = await runAgpatch(["--all", "--status"]);
  const text = (res.stdout || res.stderr).trim();
  if (res.code !== 0 || !text) {
    statusBar.text = "$(warning) agpatch: not found";
    statusBar.backgroundColor = new vscode.ThemeColor("statusBarItem.warningBackground");
    statusBar.tooltip = text || "Install agpatch or set agpatch.executablePath";
    return;
  }
  const lines = text.split(/\r?\n/).filter(Boolean);
  const broken = lines.some(
    (l) => l.includes("не найдена") || l.includes("смешанное состояние")
  );
  const unpatched = lines.some(
    (l) =>
      l.includes("НЕ пропатчен") ||
      l.includes("патч частичный") ||
      l.includes("stock")
  );
  applyStatusBarState(broken, unpatched, lines.join("\n"));
}

async function runWithOutput(args, title) {
  output.appendLine(`$ agpatch ${args.join(" ")}`);
  const res = await runAgpatch(args);
  if (res.stdout) output.appendLine(res.stdout.trimEnd());
  if (res.stderr) output.appendLine(res.stderr.trimEnd());
  output.appendLine(`[exit ${res.code}]\n`);

  await refreshStatus();
  if (res.code === 0) {
    vscode.window.showInformationMessage(`${title}: OK`);
  } else {
    vscode.window.showErrorMessage(`${title}: failed (exit ${res.code}). Check agpatch log.`);
    output.show(true);
  }
}

function activate(context) {
  output = vscode.window.createOutputChannel("agpatch");
  statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBar.command = "agpatch.check";
  statusBar.text = "$(sync~spin) agpatch";
  statusBar.show();

  context.subscriptions.push(
    statusBar,
    output,
    vscode.commands.registerCommand("agpatch.apply", () =>
      runWithOutput(["--all"], "agpatch apply")
    ),
    vscode.commands.registerCommand("agpatch.check", () =>
      runWithOutput(["--all", "--check"], "agpatch check")
    ),
    vscode.commands.registerCommand("agpatch.restore", () =>
      runWithOutput(["--all", "--restore"], "agpatch restore")
    ),
    vscode.commands.registerCommand("agpatch.showLog", () => output.show(true))
  );

  refreshStatus();
}

function deactivate() {}

module.exports = { activate, deactivate };
