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

async function refreshStatus() {
  const res = await runAgpatch(["--all", "--status"]);
  const text = (res.stdout || res.stderr).trim();
  if (res.code !== 0 || !text) {
    statusBar.text = "$(warning) agpatch: not found";
    statusBar.tooltip = text || "Install agpatch or set agpatch.executablePath";
    return;
  }
  const lines = text.split(/\r?\n/).filter(Boolean);
  const unpatched = lines.some(
    (l) => l.includes("НЕ пропатчен") || l.includes("не найдена") || l.includes("stock")
  );
  statusBar.text = unpatched ? "$(shield) agpatch: needs patch" : "$(check) agpatch: patched";
  statusBar.tooltip = lines.join("\n");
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
