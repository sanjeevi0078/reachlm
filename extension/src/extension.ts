// Thin vscode shell. All real logic lives in the pure, unit-tested modules
// (contract, viewmodel, decisionStore, webview); this file only wires them to
// the VS Code API: run the engine, open a webview, persist decisions.

import { execFile } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { promisify } from "node:util";
import * as vscode from "vscode";

import { parseScanPayload, type Finding, type ScanPayload } from "./contract";
import { DecisionStore, type Persistence } from "./decisionStore";
import { groupByLane } from "./viewmodel";
import { renderHtml } from "./webview";

const execFileAsync = promisify(execFile);

function filePersistence(workspaceRoot: string): Persistence {
  const dir = path.join(workspaceRoot, ".reachlm");
  const file = path.join(dir, "decisions.json");
  return {
    read: () => (fs.existsSync(file) ? fs.readFileSync(file, "utf8") : null),
    write: (data: string) => {
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(file, data, "utf8");
    },
  };
}

async function runEngine(root: string): Promise<ScanPayload> {
  const python = vscode.workspace
    .getConfiguration("reachlm")
    .get<string>("pythonPath", "python3");
  const { stdout } = await execFileAsync(
    python,
    ["-m", "reachlm.cli", "scan", root, "--json"],
    { cwd: root, maxBuffer: 32 * 1024 * 1024 }
  );
  return parseScanPayload(stdout);
}

function showPanel(
  context: vscode.ExtensionContext,
  payload: ScanPayload,
  store: DecisionStore
): void {
  const panel = vscode.window.createWebviewPanel(
    "reachlm",
    "ReachLM Findings",
    vscode.ViewColumn.One,
    { enableScripts: true }
  );
  const byKey = new Map<string, Finding>(payload.findings.map((f) => [f.key, f]));

  const refresh = () => {
    const decisions = new Map(store.all().map((d) => [d.key, d]));
    panel.webview.html = renderHtml(groupByLane(payload), payload.report, decisions);
  };

  panel.webview.onDidReceiveMessage(
    (msg: { type: string; key: string; humanReachable: boolean }) => {
      if (msg.type !== "decision") return;
      const finding = byKey.get(msg.key);
      if (!finding) return;
      store.record(finding, msg.humanReachable);
      refresh();
    },
    undefined,
    context.subscriptions
  );

  refresh();
}

export function activate(context: vscode.ExtensionContext): void {
  const root = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;

  context.subscriptions.push(
    vscode.commands.registerCommand("reachlm.scan", async () => {
      if (!root) {
        vscode.window.showErrorMessage("ReachLM: open a workspace folder first.");
        return;
      }
      try {
        const payload = await vscode.window.withProgress(
          { location: vscode.ProgressLocation.Notification, title: "ReachLM: scanning…" },
          () => runEngine(root)
        );
        showPanel(context, payload, new DecisionStore(filePersistence(root)));
      } catch (e) {
        vscode.window.showErrorMessage(`ReachLM scan failed: ${String(e)}`);
      }
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("reachlm.openFindings", async () => {
      const picked = await vscode.window.showOpenDialog({
        canSelectMany: false,
        filters: { JSON: ["json"] },
      });
      if (!picked || picked.length === 0) return;
      try {
        const payload = parseScanPayload(fs.readFileSync(picked[0].fsPath, "utf8"));
        const storeRoot = root ?? path.dirname(picked[0].fsPath);
        showPanel(context, payload, new DecisionStore(filePersistence(storeRoot)));
      } catch (e) {
        vscode.window.showErrorMessage(`ReachLM: could not load findings: ${String(e)}`);
      }
    })
  );
}

export function deactivate(): void {
  // no-op
}
