# ReachLM — VS Code extension

The human-in-the-loop surface for the ReachLM engine. It runs the engine, renders
findings grouped into the three review lanes, and persists Confirm/Override
decisions as a labeled dataset (the feedback flywheel).

## Architecture

The extension is a **thin consumer** of the engine's JSON contract — it never
re-implements engine logic. All real logic lives in pure, unit-tested modules:

| Module | Responsibility |
|---|---|
| [src/contract.ts](src/contract.ts) | Types mirroring `reachlm scan --json`, plus a defensive parser |
| [src/viewmodel.ts](src/viewmodel.ts) | `Finding` → view model; group into lanes ranked by ERS |
| [src/decisionStore.ts](src/decisionStore.ts) | Persist human decisions (+ AI context) to `.reachlm/decisions.json` |
| [src/webview.ts](src/webview.ts) | Pure HTML rendering of the panel |
| [src/extension.ts](src/extension.ts) | Thin vscode glue (run engine, open webview, wire messages) — no logic |

## Commands

- **ReachLM: Scan Workspace** — runs `reachlm scan <workspace> --json` (interpreter
  configurable via `reachlm.pythonPath`) and opens the review panel.
- **ReachLM: Open Findings JSON** — load a pre-generated `findings.json` instead.

## Develop

```bash
npm install
npm test        # vitest — pure-logic unit tests (17)
npm run typecheck
npm run build   # esbuild bundle -> dist/extension.js
```

The `vscode` API glue in `extension.ts` is intentionally logic-free and not unit
tested; everything it relies on is covered by the module tests above. (A full
`@vscode/test-electron` e2e harness could be added later for UI-level coverage.)

## Decision store

Each Confirm/Override writes to `.reachlm/decisions.json`, keyed by finding, with
the human verdict **and** the AI's original status/confidence/ERS — the labeled
signal the Phase-6 evaluation harness uses to measure calibration and disagreement.
