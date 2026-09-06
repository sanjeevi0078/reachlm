// A representative scan payload mirroring `reachlm scan --json`, used across the
// unit tests. Three findings, one per lane outcome.
import type { ScanPayload } from "../src/contract";

export const payload: ScanPayload = {
  version: 1,
  findings: [
    {
      key: "pyyaml@5.3.1::GHSA-pyyaml-load",
      dependency: { name: "PyYAML", version: "5.3.1" },
      advisory: {
        osv_id: "GHSA-pyyaml-load",
        aliases: ["CVE-2020-1747"],
        summary: "Arbitrary code execution via yaml.load.",
        affected_symbols: ["yaml.load"],
      },
      exploit: { epss: 0.4215, in_kev: true, kev_date_added: "2022-03-25" },
      tier1: {
        verdict: "reachable",
        distance: 1,
        path: ["app:upload_config", "config_loader:load_config"],
        unresolved_reasons: [],
      },
      tier2: null,
      ers: 91.85,
      status: "confirmed_reachable",
      lane: "queue",
    },
    {
      key: "jinja2@2.10::GHSA-jinja",
      dependency: { name: "Jinja2", version: "2.10" },
      advisory: {
        osv_id: "GHSA-jinja",
        aliases: ["CVE-2019-10906"],
        summary: "Sandbox escape.",
        affected_symbols: [],
      },
      exploit: { epss: 0.08, in_kev: false, kev_date_added: null },
      tier1: {
        verdict: "unresolved",
        distance: null,
        path: [],
        unresolved_reasons: ["getattr() reflection at app.py:38"],
      },
      tier2: {
        verdict: "reachable",
        confidence: 0.9,
        evidence_trace: [
          { step: 1, location: "app.py:dispatch:38", observation: "getattr dispatch" },
        ],
        assumptions: ["dispatch name is attacker-controlled"],
        reasoning_summary: "Reachable via the dynamic dispatcher.",
        taint_plausibility: 0.7,
      },
      ers: 63.4,
      status: "confirmed_reachable",
      lane: "queue",
    },
    {
      key: "requests@2.19.1::GHSA-requests",
      dependency: { name: "requests", version: "2.19.1" },
      advisory: {
        osv_id: "GHSA-requests",
        aliases: ["CVE-2018-18074"],
        summary: "Credential leak on redirect.",
        affected_symbols: [],
      },
      exploit: { epss: 0.0051, in_kev: false, kev_date_added: null },
      tier1: {
        verdict: "unreachable",
        distance: null,
        path: [],
        unresolved_reasons: ["no call into 'requests' found in repo"],
      },
      tier2: null,
      ers: 0.19,
      status: "confirmed_unreachable",
      lane: "dismissed",
    },
  ],
  report: {
    raw_count: 3,
    confirmed_reachable: 2,
    confirmed_unreachable: 1,
    needs_review: 0,
    queue: 2,
    dismissed: 1,
    verify_dismissal: 0,
    auto_adjudicated_pct: 100.0,
  },
};
