// Pure transforms: Finding -> FindingView, and grouping into the three review
// lanes ranked by ERS. No vscode imports — fully unit-testable.

import type { Finding, ScanPayload, ReviewLane } from "./contract";

export interface FindingView {
  key: string;
  cve: string;
  pkg: string;
  vulnerableFunction: string;
  ers: number;
  status: string;
  lane: ReviewLane;
  inKev: boolean;
  epss: number | null;
  /** Human-readable call path, or null when there is no static path. */
  callPath: string | null;
  /** Shown when there is no static path: the LLM's reasoning. */
  llmReasoning: string | null;
  evidence: { location: string; observation: string }[];
  confidence: number | null;
}

function vulnerableFunction(f: Finding): string {
  const symbols = f.advisory.affected_symbols;
  if (symbols && symbols.length > 0) {
    return symbols.join(", ");
  }
  return `any call into ${f.dependency.name}`;
}

export function toView(f: Finding): FindingView {
  const cve =
    f.advisory.aliases.find((a) => a.toUpperCase().startsWith("CVE-")) ??
    f.advisory.osv_id;

  let callPath: string | null = null;
  let llmReasoning: string | null = null;
  if (f.tier1 && f.tier1.verdict === "reachable" && f.tier1.path.length > 0) {
    callPath = f.tier1.path.join("  →  ");
  } else if (f.tier2) {
    // No resolved static path — surface the LLM's reasoning instead.
    llmReasoning =
      f.tier2.reasoning_summary ?? "(LLM returned no reasoning summary)";
  } else if (f.tier1 && f.tier1.unresolved_reasons.length > 0) {
    llmReasoning =
      "No static path. Unresolved: " + f.tier1.unresolved_reasons.join("; ");
  }

  return {
    key: f.key,
    cve,
    pkg: `${f.dependency.name}==${f.dependency.version}`,
    vulnerableFunction: vulnerableFunction(f),
    ers: f.ers ?? 0,
    status: f.status ?? "needs_review",
    lane: f.lane ?? "queue",
    inKev: f.exploit.in_kev,
    epss: f.exploit.epss,
    callPath,
    llmReasoning,
    evidence: (f.tier2?.evidence_trace ?? []).map((e) => ({
      location: e.location,
      observation: e.observation,
    })),
    confidence: f.tier2?.confidence ?? null,
  };
}

export interface LaneGroups {
  queue: FindingView[];
  verify_dismissal: FindingView[];
  dismissed: FindingView[];
}

function byErsDesc(a: FindingView, b: FindingView): number {
  return b.ers - a.ers;
}

export function groupByLane(payload: ScanPayload): LaneGroups {
  const views = payload.findings.map(toView);
  const groups: LaneGroups = { queue: [], verify_dismissal: [], dismissed: [] };
  for (const v of views) {
    groups[v.lane].push(v);
  }
  groups.queue.sort(byErsDesc);
  groups.verify_dismissal.sort(byErsDesc);
  groups.dismissed.sort(byErsDesc);
  return groups;
}
