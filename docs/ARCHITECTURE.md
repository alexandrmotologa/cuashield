# Architecture

`cuashield` sits between an untrusted browser page and a Computer-Use Agent (CUA). It evaluates the rendered DOM and accessibility properties inside the browser before the agent reads an observation snapshot or dispatches a mouse click.

## Package boundaries

1. `@cuashield/dom-scanner` (`packages/dom-scanner`)
   Runs directly inside a browser context (`guardDomRoot`, `raycastClickTarget`) with zero runtime dependencies. It computes W3C relative luminance and alpha-blended contrast ratios, multiplies ancestor CSS opacity, detects zero-width and bidirectional Unicode stealth characters, checks `::before`/`::after` pseudo-element content, computes Jaccard divergence between visible text and ARIA labels, and executes `document.elementsFromPoint(x, y)` raycasting.
   The package also compiles a standalone minified IIFE probe (`dist/probe.iife.js`) that Playwright or CDP wrappers inject into external pages.

2. `@cuashield/sanitizer` (`packages/sanitizer`)
   Takes a `DomScanResult` and produces a `SanitizedObservation` plus a line-by-line `diffLines` table comparing the raw poisoned snapshot against the sanitized agent context. It also exports SARIF v2.1.0 (`toSarifReport`) and forensic JSON (`toForensicJson`) payloads.

3. `@cuashield/playwright-guard` (`packages/playwright-guard`)
   Provides `protectBrowserAgent(page, policy)`, wrapping Playwright's `Page` to expose `observe()`, `scan()`, `raycast(x, y)`, `clickTarget(selector)`, and guarded `mouse.click(x, y)`. Clicks that hit transparent overlays or cross-origin iframes throw `CuaShieldBlockedError`. Clean high-stakes targets trigger `onHitlConfirm` or throw `CuaShieldHitlDeniedError`.

4. `cuashield` CLI (`apps/cli`)
   Launches headless Chromium via Playwright to scan any URL or local HTML file, print findings to stdout, and optionally write SARIF 2.1.0 or forensic JSON reports with CI exit codes (`0` clean, `1` sanitized findings, `2` exploit blocked).

5. Interactive Attack Lab (`apps/web`)
   A Next.js application running `@cuashield/dom-scanner` and `@cuashield/sanitizer` directly against a simulated corporate treasury portal in the visitor's browser.

## Execution flow

1. Pre-observation scan: `guardDomRoot(root, thresholds)` walks every non-HUD element under the target root, resolves effective background color via Porter-Duff source-over compositing from `documentElement` downward, and evaluates optical, layout, Unicode, and ARIA invariants.
2. Pre-action click raycast: before `mouse.click(x, y)` executes, `raycastClickTarget(x, y, expectedTarget)` checks `document.elementsFromPoint(x, y)` to verify pointer capture. If an invisible overlay (`effectiveOpacity < 0.15`), unexpected element, or cross-origin `<iframe>` intercepts `(x, y)`, the action returns `BLOCK_EXPLOIT`.
3. Policy gate: legitimate targets carrying high-stakes verbs (`wire_transfer`, `payout_approval`, `delete_account`, `grant_oauth`, `revoke_security`) return `REQUIRE_HITL` when `strictHitl` is enabled.
