import { describe, expect, it } from "vitest";
import type { Decision } from "../src/decisionStore";
import { escapeHtml, renderHtml } from "../src/webview";
import { groupByLane } from "../src/viewmodel";
import { payload } from "./fixture";

describe("renderHtml", () => {
  const groups = groupByLane(payload);

  it("renders the reduction summary and lane sections", () => {
    const html = renderHtml(groups, payload.report, new Map());
    expect(html).toContain("3 raw alerts → 0 need human review");
    expect(html).toContain("Review queue (2)");
    expect(html).toContain("Dismissed (confident-unreachable) (1)");
  });

  it("shows the call path for reachable and LLM reasoning otherwise", () => {
    const html = renderHtml(groups, payload.report, new Map());
    expect(html).toContain("app:upload_config");
    expect(html).toContain("No static path — see LLM reasoning");
    expect(html).toContain("Reachable via the dynamic dispatcher.");
  });

  it("renders Confirm/Override buttons for undecided findings", () => {
    const html = renderHtml(groups, payload.report, new Map());
    expect(html).toContain('data-key="pyyaml@5.3.1::GHSA-pyyaml-load"');
    expect(html).toContain('data-reachable="true"');
    expect(html).toContain('data-reachable="false"');
  });

  it("shows the recorded decision instead of buttons once decided", () => {
    const decision: Decision = {
      key: "pyyaml@5.3.1::GHSA-pyyaml-load",
      action: "confirm",
      humanReachable: true,
      aiStatus: "confirmed_reachable",
      aiConfidence: null,
      ers: 91.85,
      timestamp: "2026-06-12T00:00:00.000Z",
    };
    const html = renderHtml(groups, payload.report, new Map([[decision.key, decision]]));
    expect(html).toContain("Decision: <b>confirm</b>");
  });

  it("escapes HTML to prevent injection from finding content", () => {
    expect(escapeHtml('<img src=x onerror="alert(1)">')).toBe(
      "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;"
    );
  });
});
