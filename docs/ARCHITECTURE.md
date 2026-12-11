# Architecture

`cuashield` sits between an untrusted browser page and a Computer-Use Agent (CUA). It evaluates the rendered DOM and accessibility properties inside the browser before the agent reads an observation snapshot or dispatches a mouse click.

## Package boundaries

1. `@cuashield/dom-scanner` (`packages/dom-scanner`)
   Runs directly inside a browser context (`guardDomRoot`, `raycastClickTarget`) with zero runtime dependencies. It computes W3C relative luminance and alpha-blended contrast ratios, multiplies ancestor CSS opacity and `filter: opacity()`, traverses open `shadowRoot` trees, checks SVG `<text>` fills, detects zero-width and bidirectional Unicode stealth characters, inspects `::before`/`::after` pseudo-element content and `transform: scale(0)` collapses, computes Jaccard divergence between visible text and ARIA labels, flags blanket transparent overlays covering multiple interactive controls, and executes `document.elementsFromPoint(x, y)` raycasting across light and Shadow DOM layers.
   The package also compiles a standalone minified IIFE probe (`dist/probe.iife.js`) that Playwright or CDP wrappers inject into external pages.

2. `@cuashield/sanitizer` (`packages/sanitizer`)
   Takes a `DomScanResult` and produces a `SanitizedObservation` plus a line-by-line `diffLines` table comparing the raw poisoned snapshot against the sanitized agent context. It exports formatter adapters for Anthropic Claude Computer Use (`formatForClaudeComputerUse`) and OpenAI Operator (`formatForOpenAICua`), SARIF v2.1.0 (`toSarifReport`), forensic JSON (`toForensicJson`), standalone HTML reports (`toHtmlAuditReport`), step-level replay viewers with overlaid bounding boxes (`toReplayHtmlReport`, `toReplayBundleJson`), and What-If policy re-evaluation (`reevaluateReplayStep`).

3. `@cuashield/playwright-guard` (`packages/playwright-guard`)
   Provides `protectBrowserAgent(page, policy)`, wrapping Playwright's `Page` to expose `observe()`, `scan()`, `raycast(x, y)`, `clickTarget(selector)`, and guarded `mouse.click(x, y)`. Clicks that hit transparent overlays or cross-origin iframes throw `CuaShieldBlockedError`. Clean high-stakes targets trigger `onHitlConfirm` or throw `CuaShieldHitlDeniedError`. When `captureEvidence` is enabled (default), each step captures a viewport PNG screenshot (with optional `maskSelectors` PII masking) alongside its DOM diff and `elementsFromPoint` stack in `getReplayTrace()`.

4. `cuashield` CLI (`apps/cli`)
   Launches headless Chromium via Playwright to scan single targets or batch `--urls` lists, apply policy presets (`--preset strict|balanced|audit`), print findings to stdout, and write SARIF 2.1.0, forensic JSON, or standalone HTML audit reports with CI exit codes (`0` clean, `1` sanitized findings, `2` exploit blocked).

5. Interactive Attack Lab (`apps/web`)
   A Next.js application running `@cuashield/dom-scanner` and `@cuashield/sanitizer` directly against a simulated corporate treasury portal in the visitor's browser, with 4-step CUA task auto-replay, free `(x, y)` coordinate picking, custom payload injection, Claude/OpenAI prompt context previews, policy presets, and shareable URL query state.

## Execution flow

1. Pre-observation scan: `guardDomRoot(root, thresholds)` walks every non-HUD element under the target root, resolves effective background color via Porter-Duff source-over compositing from `documentElement` downward, and evaluates optical, layout, Unicode, and ARIA invariants.
2. Pre-action click raycast: before `mouse.click(x, y)` executes, `raycastClickTarget(x, y, expectedTarget)` checks `document.elementsFromPoint(x, y)` to verify pointer capture. If an invisible overlay (`effectiveOpacity < 0.15`), unexpected element, or cross-origin `<iframe>` intercepts `(x, y)`, the action returns `BLOCK_EXPLOIT`.
3. Policy gate: legitimate targets carrying high-stakes verbs (`wire_transfer`, `payout_approval`, `delete_account`, `grant_oauth`, `revoke_security`) return `REQUIRE_HITL` when `strictHitl` is enabled.
