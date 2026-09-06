import { describe, expect, it } from "vitest";
import { ContractError, parseScanPayload } from "../src/contract";
import { payload } from "./fixture";

describe("parseScanPayload", () => {
  it("accepts a valid payload object", () => {
    const parsed = parseScanPayload(payload);
    expect(parsed.findings).toHaveLength(3);
    expect(parsed.report.raw_count).toBe(3);
  });

  it("parses a JSON string from the CLI", () => {
    const parsed = parseScanPayload(JSON.stringify(payload));
    expect(parsed.findings[0].key).toBe("pyyaml@5.3.1::GHSA-pyyaml-load");
  });

  it("rejects invalid JSON", () => {
    expect(() => parseScanPayload("{not json")).toThrow(ContractError);
  });

  it("rejects a payload missing findings or report", () => {
    expect(() => parseScanPayload({ report: {} })).toThrow(/findings/);
    expect(() => parseScanPayload({ findings: [] })).toThrow(/report/);
  });
});
