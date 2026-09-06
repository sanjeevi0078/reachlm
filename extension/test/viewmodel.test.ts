import { describe, expect, it } from "vitest";
import { groupByLane, toView } from "../src/viewmodel";
import { payload } from "./fixture";

describe("toView", () => {
  it("maps a reachable finding to a call path", () => {
    const v = toView(payload.findings[0]);
    expect(v.cve).toBe("CVE-2020-1747");
    expect(v.pkg).toBe("PyYAML==5.3.1");
    expect(v.vulnerableFunction).toBe("yaml.load");
    expect(v.callPath).toBe("app:upload_config  →  config_loader:load_config");
    expect(v.llmReasoning).toBeNull();
    expect(v.inKev).toBe(true);
  });

  it("surfaces LLM reasoning + evidence when there is no static path", () => {
    const v = toView(payload.findings[1]);
    expect(v.callPath).toBeNull();
    expect(v.llmReasoning).toBe("Reachable via the dynamic dispatcher.");
    expect(v.evidence).toHaveLength(1);
    expect(v.evidence[0].location).toBe("app.py:dispatch:38");
    expect(v.confidence).toBe(0.9);
    // module-level sink (no affected_symbols) describes the package
    expect(v.vulnerableFunction).toBe("any call into Jinja2");
  });
});

describe("groupByLane", () => {
  it("buckets findings into lanes ranked by ERS", () => {
    const groups = groupByLane(payload);
    expect(groups.queue.map((v) => v.key)).toEqual([
      "pyyaml@5.3.1::GHSA-pyyaml-load", // ERS 91.85 first
      "jinja2@2.10::GHSA-jinja", // 63.4
    ]);
    expect(groups.dismissed).toHaveLength(1);
    expect(groups.verify_dismissal).toHaveLength(0);
  });
});
