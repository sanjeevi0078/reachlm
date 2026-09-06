// Types mirroring the engine's `reachlm scan --json` output, plus a defensive
// parser. The extension renders this contract and never re-implements engine
// logic. Keep these in sync with src/reachlm/models.py.

export type StaticVerdict = "reachable" | "unreachable" | "unresolved";
export type LLMVerdict = "reachable" | "unreachable" | "uncertain";
export type AdjudicationStatus =
  | "confirmed_reachable"
  | "confirmed_unreachable"
  | "needs_review";
export type ReviewLane = "queue" | "dismissed" | "verify_dismissal";

export interface EvidenceStep {
  step: number;
  location: string;
  observation: string;
}

export interface Tier1Result {
  verdict: StaticVerdict;
  distance: number | null;
  path: string[];
  unresolved_reasons: string[];
}

export interface Tier2Result {
  verdict: LLMVerdict;
  confidence: number;
  evidence_trace: EvidenceStep[];
  assumptions: string[];
  reasoning_summary: string | null;
  taint_plausibility: number | null;
}

export interface Finding {
  key: string;
  dependency: { name: string; version: string };
  advisory: {
    osv_id: string;
    aliases: string[];
    summary: string | null;
    affected_symbols: string[];
  };
  exploit: {
    epss: number | null;
    in_kev: boolean;
    kev_date_added: string | null;
  };
  tier1: Tier1Result | null;
  tier2: Tier2Result | null;
  ers: number | null;
  status: AdjudicationStatus | null;
  lane: ReviewLane | null;
}

export interface AdjudicationReport {
  raw_count: number;
  confirmed_reachable: number;
  confirmed_unreachable: number;
  needs_review: number;
  queue: number;
  dismissed: number;
  verify_dismissal: number;
  auto_adjudicated_pct: number;
}

export interface ScanPayload {
  version: number;
  findings: Finding[];
  report: AdjudicationReport;
}

export class ContractError extends Error {}

export function parseScanPayload(raw: unknown): ScanPayload {
  let data: unknown = raw;
  if (typeof raw === "string") {
    try {
      data = JSON.parse(raw);
    } catch (e) {
      throw new ContractError(`findings JSON is not valid JSON: ${String(e)}`);
    }
  }
  if (!data || typeof data !== "object") {
    throw new ContractError("scan payload must be an object");
  }
  const obj = data as Record<string, unknown>;
  if (!Array.isArray(obj.findings)) {
    throw new ContractError("scan payload is missing a 'findings' array");
  }
  if (!obj.report || typeof obj.report !== "object") {
    throw new ContractError("scan payload is missing a 'report' object");
  }
  // Trust the engine's shapes beyond these structural checks; it owns validation.
  return data as ScanPayload;
}
