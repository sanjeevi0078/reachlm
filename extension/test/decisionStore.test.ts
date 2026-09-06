import { describe, expect, it } from "vitest";
import {
  DecisionStore,
  MemoryPersistence,
  type Persistence,
} from "../src/decisionStore";
import { payload } from "./fixture";

const fixedNow = () => new Date("2026-06-12T00:00:00Z");

describe("DecisionStore", () => {
  it("records a confirm when the human agrees with the AI", () => {
    const store = new DecisionStore(new MemoryPersistence(), fixedNow);
    const d = store.record(payload.findings[0], true); // AI: confirmed_reachable
    expect(d.action).toBe("confirm");
    expect(d.humanReachable).toBe(true);
    expect(d.aiStatus).toBe("confirmed_reachable");
    expect(d.timestamp).toBe("2026-06-12T00:00:00.000Z");
  });

  it("records an override when the human disagrees", () => {
    const store = new DecisionStore(new MemoryPersistence(), fixedNow);
    const d = store.record(payload.findings[0], false, "false positive");
    expect(d.action).toBe("override");
    expect(d.note).toBe("false positive");
  });

  it("persists and reloads from storage", () => {
    const persistence = new MemoryPersistence();
    new DecisionStore(persistence, fixedNow).record(payload.findings[2], false);

    const reloaded = new DecisionStore(persistence, fixedNow);
    const d = reloaded.get("requests@2.19.1::GHSA-requests");
    expect(d?.humanReachable).toBe(false);
    expect(d?.aiConfidence).toBeNull(); // requests had no tier2
  });

  it("captures AI confidence for calibration analysis", () => {
    const store = new DecisionStore(new MemoryPersistence(), fixedNow);
    const d = store.record(payload.findings[1], true); // jinja2, tier2 conf 0.9
    expect(d.aiConfidence).toBe(0.9);
  });

  it("starts fresh on a corrupt store instead of crashing", () => {
    const corrupt: Persistence = { read: () => "{not json", write: () => {} };
    const store = new DecisionStore(corrupt, fixedNow);
    expect(store.all()).toEqual([]);
  });
});
