// Pure HTML rendering for the review panel. No vscode imports so it can be
// unit-tested for content; the shell injects this string into a webview.

import type { AdjudicationReport } from "./contract";
import type { Decision } from "./decisionStore";
import type { FindingView, LaneGroups } from "./viewmodel";

export function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function reachabilityBlock(v: FindingView): string {
  if (v.callPath) {
    return `<div class="path"><span class="label">Call path:</span> ${escapeHtml(
      v.callPath
    )}</div>`;
  }
  const reasoning = v.llmReasoning
    ? escapeHtml(v.llmReasoning)
    : "no reasoning available";
  const evidence = v.evidence
    .map(
      (e) =>
        `<li><code>${escapeHtml(e.location)}</code> — ${escapeHtml(
          e.observation
        )}</li>`
    )
    .join("");
  const conf = v.confidence != null ? ` (confidence ${v.confidence.toFixed(2)})` : "";
  return `<div class="path nostatic"><span class="label">No static path — see LLM reasoning${conf}:</span> ${reasoning}${
    evidence ? `<ul class="evidence">${evidence}</ul>` : ""
  }</div>`;
}

function findingCard(v: FindingView, decision: Decision | undefined): string {
  const flags: string[] = [];
  if (v.inKev) flags.push('<span class="flag kev">KEV</span>');
  if (v.epss != null) flags.push(`<span class="flag">EPSS ${v.epss.toFixed(3)}</span>`);

  const decided = decision
    ? `<div class="decided">Decision: <b>${decision.action}</b> → ${
        decision.humanReachable ? "reachable" : "unreachable"
      }</div>`
    : `<div class="actions">
         <button data-key="${escapeHtml(v.key)}" data-reachable="true" class="confirm">Reachable</button>
         <button data-key="${escapeHtml(v.key)}" data-reachable="false" class="override">Not reachable</button>
       </div>`;

  return `<div class="card status-${v.status}">
    <div class="head">
      <span class="ers">ERS ${v.ers.toFixed(1)}</span>
      <span class="cve">${escapeHtml(v.cve)}</span>
      <span class="pkg">${escapeHtml(v.pkg)}</span>
      ${flags.join(" ")}
      <span class="status">${escapeHtml(v.status)}</span>
    </div>
    <div class="sink"><span class="label">Vulnerable function:</span> <code>${escapeHtml(
      v.vulnerableFunction
    )}</code></div>
    ${reachabilityBlock(v)}
    ${decided}
  </div>`;
}

function laneSection(
  title: string,
  views: FindingView[],
  decisions: Map<string, Decision>,
  collapsed = false
): string {
  if (views.length === 0) return "";
  const cards = views.map((v) => findingCard(v, decisions.get(v.key))).join("\n");
  return `<details ${collapsed ? "" : "open"}>
    <summary>${escapeHtml(title)} (${views.length})</summary>
    ${cards}
  </details>`;
}

export function renderHtml(
  groups: LaneGroups,
  report: AdjudicationReport,
  decisions: Map<string, Decision>
): string {
  const summary = `${report.raw_count} raw alerts → ${report.needs_review} need human review (${report.auto_adjudicated_pct.toFixed(
    0
  )}% auto-adjudicated)`;

  return `<!DOCTYPE html>
<html><head><meta charset="utf-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';" />
<style>
  body { font-family: var(--vscode-font-family, sans-serif); padding: 12px; }
  .summary { font-size: 1.1em; margin-bottom: 12px; }
  .card { border: 1px solid var(--vscode-panel-border, #444); border-radius: 6px; padding: 10px; margin: 8px 0; }
  .head { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  .ers { font-weight: bold; }
  .flag { font-size: 0.8em; padding: 1px 6px; border-radius: 3px; background: #555; }
  .flag.kev { background: #a33; }
  .label { color: var(--vscode-descriptionForeground, #999); }
  .nostatic { font-style: italic; }
  .actions button { margin-right: 8px; }
  .decided { color: var(--vscode-descriptionForeground, #999); margin-top: 6px; }
  details > summary { cursor: pointer; font-weight: bold; margin: 10px 0; }
</style></head>
<body>
  <div class="summary">${escapeHtml(summary)}</div>
  ${laneSection("Review queue", groups.queue, decisions)}
  ${laneSection("Verify dismissal (unreachable but exploited)", groups.verify_dismissal, decisions)}
  ${laneSection("Dismissed (confident-unreachable)", groups.dismissed, decisions, true)}
  <script>
    const vscode = acquireVsCodeApi();
    document.querySelectorAll("button[data-key]").forEach((b) => {
      b.addEventListener("click", () => {
        vscode.postMessage({
          type: "decision",
          key: b.getAttribute("data-key"),
          humanReachable: b.getAttribute("data-reachable") === "true",
        });
      });
    });
  </script>
</body></html>`;
}
