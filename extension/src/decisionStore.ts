// The feedback flywheel: persist human Confirm/Override decisions as a labeled
// dataset. Storage is injected (a simple read/write seam) so the store is pure
// and unit-testable; the extension wires it to a workspace file.

import type { AdjudicationStatus, Finding } from "./contract";

export type HumanAction = "confirm" | "override";

export interface Decision {
  key: string;
  /** Did the human confirm the AI's resolution, or override it? */
  action: HumanAction;
  /** The human's final reachability call. */
  humanReachable: boolean;
  /** What the AI said, captured for calibration analysis in Phase 6. */
  aiStatus: AdjudicationStatus | null;
  aiConfidence: number | null;
  ers: number | null;
  note?: string;
  timestamp: string;
}

export interface Persistence {
  read(): string | null;
  write(data: string): void;
}

/** In-memory persistence — handy for tests and dry runs. */
export class MemoryPersistence implements Persistence {
  private data: string | null = null;
  read(): string | null {
    return this.data;
  }
  write(data: string): void {
    this.data = data;
  }
}

function aiReachable(status: AdjudicationStatus | null): boolean | null {
  if (status === "confirmed_reachable") return true;
  if (status === "confirmed_unreachable") return false;
  return null; // needs_review — no AI resolution to agree/disagree with
}

export class DecisionStore {
  private decisions: Map<string, Decision>;

  constructor(private persistence: Persistence, private now: () => Date = () => new Date()) {
    this.decisions = new Map();
    const raw = persistence.read();
    if (raw) {
      try {
        const arr = JSON.parse(raw) as Decision[];
        for (const d of arr) this.decisions.set(d.key, d);
      } catch {
        // Corrupt store: start fresh rather than crash the panel.
        this.decisions = new Map();
      }
    }
  }

  get(key: string): Decision | undefined {
    return this.decisions.get(key);
  }

  all(): Decision[] {
    return [...this.decisions.values()];
  }

  /**
   * Record a human reachability decision for a finding. `action` is derived:
   * if the human's call matches the AI resolution it's a confirm, else override.
   */
  record(finding: Finding, humanReachable: boolean, note?: string): Decision {
    const ai = aiReachable(finding.status);
    const action: HumanAction = ai === humanReachable ? "confirm" : "override";
    const decision: Decision = {
      key: finding.key,
      action,
      humanReachable,
      aiStatus: finding.status,
      aiConfidence: finding.tier2?.confidence ?? null,
      ers: finding.ers,
      note: note && note.length > 0 ? note : undefined,
      timestamp: this.now().toISOString(),
    };
    this.decisions.set(finding.key, decision);
    this.persistence.write(JSON.stringify(this.all(), null, 2));
    return decision;
  }
}
