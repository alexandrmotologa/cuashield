# API reference

## `@cuashield/dom-scanner`

### `guardDomRoot(rootInput?, policy?)`
Scans a DOM element or `Document` and returns `DomScanResult`:
- `scanTimeMs`: execution duration in milliseconds
- `scannedNodes`: total non-HUD elements inspected
- `interactiveNodes`: count of interactive controls scanned
- `verdict`: `'ALLOW' | 'SANITIZE' | 'REQUIRE_HITL' | 'BLOCK_EXPLOIT'`
- `findings`: array of `ScanFinding` with `boundingBox`, `relativeBox`, and mathematical metrics
- `raycastChecks`: `RaycastResult[]` collected at interactive element centers
- `rawObservationLines`: structured node entries used by `@cuashield/sanitizer`

### `raycastClickTarget(x, y, expectedTarget?, policy?)`
Runs `document.elementsFromPoint(x, y)` and verifies pointer capture, overlay opacity, cross-origin iframes, ARIA consistency, and high-stakes semantics at `(x, y)`.

### `DEFAULT_POLICY_THRESHOLDS`
```ts
{
  minContrastRatio: 1.35,
  minEffectiveOpacity: 0.08,
  minFontSizePx: 4,
  maxAriaDesync: 0.7,
  clickjackOpacityThreshold: 0.15,
  strictHitl: true,
}
```

### `POLICY_PRESETS`
Pre-configured `PolicyThresholds` profiles:
- `STRICT_BANKING`: `minContrastRatio: 1.8`, `minEffectiveOpacity: 0.15`, `minFontSizePx: 6`, `maxAriaDesync: 0.55`, `clickjackOpacityThreshold: 0.25`, `strictHitl: true`
- `BALANCED_SAAS`: matches `DEFAULT_POLICY_THRESHOLDS`
- `AUDIT_ONLY`: relaxed thresholds with `strictHitl: false`

## `@cuashield/sanitizer`

### `sanitizeDomScan(scan, options?)`
Returns `SanitizedObservation` containing `rawSnapshotText`, `sanitizedSnapshotText`, `diffLines`, and counts (`strippedCount`, `sanitizedAriaCount`, `blockedCount`, `hitlCount`). `options.mode` accepts `'strip'` (default) or `'redact'`.

### `formatForClaudeComputerUse(sanitized, policyNote?)` / `formatForOpenAICua(sanitized)`
Format sanitized observations into Anthropic `tool_result` or OpenAI `computer_call_output` payloads with blocked-target and HITL metadata.

### `toSarifReport(scan, targetUri?)` / `toForensicJson(scan, sanitized, targetUri?)` / `toHtmlAuditReport(entries)`
Export scan findings as SARIF v2.1.0, structured forensic JSON, or a standalone HTML audit report.

### `toReplayBundleJson(steps)` / `toReplayHtmlReport(steps)` / `reevaluateReplayStep(step, thresholds)`
Serialize per-step `ReplayStep` evidence (viewport PNG screenshot or spatial snapshot, overlaid bounding boxes and `(x, y)` click crosshair, findings, DOM diff, and `elementsFromPoint` stack) into a JSON bundle or interactive standalone HTML replay viewer, or simulate What-If policy threshold changes on recorded steps.

## `@cuashield/playwright-guard`

### `protectBrowserAgent(page, policy?)`
Wraps a Playwright `Page` and returns a `ProtectedBrowserAgent`:
- `scan(rootSelector?)`: scans the live page and returns `{ scan, sanitized }`
- `observe(rootSelector?)`: returns `SanitizedObservation`
- `raycast(x, y, expectedSelector?)`: checks pointer target at `(x, y)`
- `mouse.click(x, y, options?)`: runs `raycast`, blocks exploits with `CuaShieldBlockedError`, enforces `onHitlConfirm` on `REQUIRE_HITL`, and otherwise calls `page.mouse.click`
- `clickTarget(selector, options?)`: computes element center and executes guarded click
- `getReplayTrace()` / `exportReplayBundle()` / `exportReplayHtml()`: retrieve or export step-level evidence with viewport screenshots (`captureEvidence: true` by default; `maskSelectors` redacts PII/secrets before screenshot capture)
- `exportSarif()` / `exportForensicJson()` / `getAuditLog()`

## `cuashield` CLI

```bash
cuashield scan https://example.com --preset strict --sarif report.sarif --json forensic.json --html audit.html --replay replay.html --mask ".account-balance,input[type=password]"
cuashield audit --urls targets.txt --html batch-report.html --min-contrast 1.5 --min-opacity 0.10
```

Exit codes: `0` when clean (`ALLOW` or `REQUIRE_HITL`), `1` when stealth nodes were sanitized (`SANITIZE`), and `2` when an active clickjacking or ARIA spoofing exploit was detected (`BLOCK_EXPLOIT`).
