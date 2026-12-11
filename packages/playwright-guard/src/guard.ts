import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import {
  DEFAULT_POLICY_THRESHOLDS,
  type DomScanResult,
  type PolicyThresholds,
  type RaycastResult,
  type ScanFinding,
} from '@cuashield/dom-scanner';
import {
  sanitizeDomScan,
  toForensicJson,
  toReplayBundleJson,
  toReplayHtmlReport,
  toSarifReport,
  type ReplayStep,
  type SanitizedObservation,
  type SanitizeOptions,
  type SarifLog,
} from '@cuashield/sanitizer';

export interface MouseClickOptions {
  button?: 'left' | 'right' | 'middle';
  clickCount?: number;
  delay?: number;
  expectedSelector?: string;
}

export interface PlaywrightLocatorLike {
  first(): PlaywrightLocatorLike;
  boundingBox(): Promise<{ x: number; y: number; width: number; height: number } | null>;
}

export interface PlaywrightPageLike {
  url(): string;
  title(): Promise<string>;
  evaluate<R, Arg = unknown>(pageFunction: ((arg: Arg) => R) | string, arg?: Arg): Promise<R>;
  locator(selector: string): PlaywrightLocatorLike;
  viewportSize?: () => { width: number; height: number } | null;
  screenshot?: (options?: {
    type?: 'png' | 'jpeg';
    fullPage?: boolean;
    mask?: never[];
  }) => Promise<Buffer>;
  mouse: {
    click(x: number, y: number, options?: { button?: 'left' | 'right' | 'middle'; clickCount?: number; delay?: number }): Promise<void>;
  };
}

export interface GuardPolicy {
  thresholds?: Partial<PolicyThresholds>;
  sanitizeMode?: SanitizeOptions['mode'];
  rootSelector?: string;
  /** Capture per-step viewport PNG screenshot + DOM/raycast replay state (default: true) */
  captureEvidence?: boolean;
  /** CSS selectors masked in Playwright screenshots (for PII, account balances, or secrets) */
  maskSelectors?: string[];
  onHitlConfirm?: (raycast: RaycastResult) => Promise<boolean> | boolean;
  onSecurityAlert?: (event: { type: 'finding' | 'raycast'; payload: ScanFinding | RaycastResult }) => void;
}

export interface AuditEntry {
  timestamp: string;
  url: string;
  action: 'scan' | 'click' | 'clickTarget';
  verdict: string;
  details: string;
}

export class CuaShieldBlockedError extends Error {
  public readonly raycast: RaycastResult;
  public readonly category: string;

  constructor(raycast: RaycastResult) {
    super(`[cuashield BLOCK_EXPLOIT] ${raycast.category ?? 'BLOCKED'}: ${raycast.reason}`);
    this.name = 'CuaShieldBlockedError';
    this.raycast = raycast;
    this.category = raycast.category ?? 'CLICKJACK_INTERCEPT';
  }
}

export class CuaShieldHitlDeniedError extends Error {
  public readonly raycast: RaycastResult;

  constructor(raycast: RaycastResult) {
    super(`[cuashield REQUIRE_HITL] Human-in-the-Loop confirmation required or denied: ${raycast.reason}`);
    this.name = 'CuaShieldHitlDeniedError';
    this.raycast = raycast;
  }
}

let cachedProbeSource: string | null = null;

/**
 * Load the compiled zero-dependency IIFE browser probe from @cuashield/dom-scanner/probe.
 */
export function getBrowserProbeSource(): string {
  if (cachedProbeSource) return cachedProbeSource;
  const require = createRequire(import.meta.url);
  const probePath = require.resolve('@cuashield/dom-scanner/probe');
  cachedProbeSource = readFileSync(probePath, 'utf8');
  return cachedProbeSource;
}

export interface ProtectedBrowserAgent<TPage extends PlaywrightPageLike = PlaywrightPageLike> {
  readonly rawPage: TPage;
  readonly policy: Required<Pick<GuardPolicy, 'sanitizeMode'>> & GuardPolicy;
  ensureProbeInjected(): Promise<void>;
  scan(rootSelector?: string): Promise<{ scan: DomScanResult; sanitized: SanitizedObservation }>;
  observe(rootSelector?: string): Promise<SanitizedObservation>;
  raycast(x: number, y: number, expectedSelector?: string): Promise<RaycastResult>;
  clickTarget(selector: string, options?: Omit<MouseClickOptions, 'expectedSelector'>): Promise<RaycastResult>;
  mouse: {
    click(x: number, y: number, options?: MouseClickOptions): Promise<RaycastResult>;
  };
  getAuditLog(): AuditEntry[];
  getReplayTrace(): ReplayStep[];
  getLastScan(): { scan: DomScanResult; sanitized: SanitizedObservation } | null;
  exportSarif(): SarifLog | null;
  exportForensicJson(): string | null;
  exportReplayBundle(): string;
  exportReplayHtml(): string;
}

/**
 * Wrap a Playwright Page with pre-observation DOM sanitization and pre-click spatial raycasting.
 */
export function protectBrowserAgent<TPage extends PlaywrightPageLike>(
  page: TPage,
  policy: GuardPolicy = {}
): ProtectedBrowserAgent<TPage> {
  const thresholds: PolicyThresholds = {
    ...DEFAULT_POLICY_THRESHOLDS,
    ...policy.thresholds,
  };
  const sanitizeMode = policy.sanitizeMode ?? 'strip';
  const captureEvidence = policy.captureEvidence ?? true;
  const auditLog: AuditEntry[] = [];
  const replayTrace: ReplayStep[] = [];
  let lastScan: { scan: DomScanResult; sanitized: SanitizedObservation } | null = null;

  const tryCaptureScreenshot = async (): Promise<string | undefined> => {
    if (!captureEvidence || typeof page.screenshot !== 'function') return undefined;
    try {
      const maskLocators =
        policy.maskSelectors && policy.maskSelectors.length > 0
          ? policy.maskSelectors.map((sel) => page.locator(sel))
          : undefined;
      const buf = await page.screenshot({
        type: 'png',
        fullPage: false,
        ...(maskLocators ? { mask: maskLocators as unknown as never[] } : {}),
      });
      return buf.toString('base64');
    } catch {
      return undefined;
    }
  };

  const getViewportMetadata = (): { width: number; height: number } | undefined => {
    if (typeof page.viewportSize === 'function') {
      const vp = page.viewportSize();
      if (vp) return vp;
    }
    return undefined;
  };

  const ensureProbeInjected = async (): Promise<void> => {
    const alreadyLoaded = await page.evaluate(() => {
      return Boolean((globalThis as { __cuashield?: unknown }).__cuashield);
    });
    if (!alreadyLoaded) {
      const source = getBrowserProbeSource();
      await page.evaluate((code: string) => {
        const fn = new Function(code);
        fn();
      }, source);
    }
  };

  const scan = async (
    rootSelector = policy.rootSelector
  ): Promise<{ scan: DomScanResult; sanitized: SanitizedObservation }> => {
    await ensureProbeInjected();
    const rawScan = await page.evaluate(
      ({ selector, th }: { selector?: string; th: PolicyThresholds }) => {
        const api = (globalThis as unknown as {
          __cuashield: {
            guardDomRoot: (root: Element | Document | null, policy: PolicyThresholds) => DomScanResult;
          };
        }).__cuashield;
        const root = selector ? document.querySelector(selector) : document.body;
        return api.guardDomRoot(root ?? document.body, th);
      },
      { selector: rootSelector, th: thresholds }
    );

    const sanitized = sanitizeDomScan(rawScan, { mode: sanitizeMode });
    lastScan = { scan: rawScan, sanitized };

    if (policy.onSecurityAlert) {
      for (const finding of rawScan.findings) {
        policy.onSecurityAlert({ type: 'finding', payload: finding });
      }
    }

    const timestamp = new Date().toISOString();
    const screenshotBase64 = await tryCaptureScreenshot();
    const viewport = getViewportMetadata();

    auditLog.push({
      timestamp,
      url: page.url(),
      action: 'scan',
      verdict: rawScan.verdict,
      details: `Scanned ${rawScan.scannedNodes} nodes (${rawScan.findings.length} findings) in ${rawScan.scanTimeMs}ms`,
    });

    replayTrace.push({
      stepIndex: replayTrace.length + 1,
      timestamp,
      url: page.url(),
      action: 'scan',
      verdict: rawScan.verdict,
      reason: `Scanned ${rawScan.scannedNodes} nodes (${rawScan.findings.length} findings) in ${rawScan.scanTimeMs}ms`,
      viewport,
      thresholds: { ...thresholds },
      screenshotBase64,
      scanSummary: {
        scanTimeMs: rawScan.scanTimeMs,
        scannedNodes: rawScan.scannedNodes,
        findingsCount: rawScan.findings.length,
        strippedCount: sanitized.strippedCount,
        sanitizedAriaCount: sanitized.sanitizedAriaCount,
        blockedCount: sanitized.blockedCount,
        hitlCount: sanitized.hitlCount,
      },
      findings: rawScan.findings,
      diffLines: sanitized.diffLines,
    });

    return lastScan;
  };

  const observe = async (rootSelector = policy.rootSelector): Promise<SanitizedObservation> => {
    const result = await scan(rootSelector);
    return result.sanitized;
  };

  const raycast = async (
    x: number,
    y: number,
    expectedSelector?: string
  ): Promise<RaycastResult> => {
    await ensureProbeInjected();
    return page.evaluate(
      ({ px, py, selector, th }: { px: number; py: number; selector?: string; th: PolicyThresholds }) => {
        const api = (globalThis as unknown as {
          __cuashield: {
            raycastClickTarget: (
              x: number,
              y: number,
              expectedTarget?: Element | null,
              policy?: PolicyThresholds
            ) => RaycastResult;
          };
        }).__cuashield;
        const expectedEl = selector ? document.querySelector(selector) : null;
        return api.raycastClickTarget(px, py, expectedEl, th);
      },
      { px: x, py: y, selector: expectedSelector, th: thresholds }
    );
  };

  const guardedClick = async (
    x: number,
    y: number,
    options?: MouseClickOptions,
    actionKind: 'click' | 'clickTarget' = 'click'
  ): Promise<RaycastResult> => {
    const check = await raycast(x, y, options?.expectedSelector);
    const timestamp = new Date().toISOString();
    const screenshotBase64 = await tryCaptureScreenshot();
    const viewport = getViewportMetadata();

    if (check.verdict === 'BLOCK_EXPLOIT') {
      policy.onSecurityAlert?.({ type: 'raycast', payload: check });
      auditLog.push({
        timestamp,
        url: page.url(),
        action: actionKind,
        verdict: check.verdict,
        details: `Blocked click at (${x}, ${y}): ${check.reason}`,
      });
      replayTrace.push({
        stepIndex: replayTrace.length + 1,
        timestamp,
        url: page.url(),
        action: actionKind,
        verdict: check.verdict,
        reason: check.reason,
        coordinates: { x, y },
        viewport,
        thresholds: { ...thresholds },
        expectedSelector: check.expectedSelector,
        topHitSelector: check.topHitSelector,
        screenshotBase64,
        findings: lastScan?.scan.findings,
        diffLines: lastScan?.sanitized.diffLines,
        raycastStack: check.stack,
      });
      throw new CuaShieldBlockedError(check);
    }

    if (check.verdict === 'REQUIRE_HITL') {
      policy.onSecurityAlert?.({ type: 'raycast', payload: check });
      const approved = policy.onHitlConfirm ? await policy.onHitlConfirm(check) : false;
      const hitlVerdict = approved ? 'ALLOW_HITL' : 'DENY_HITL';
      auditLog.push({
        timestamp,
        url: page.url(),
        action: actionKind,
        verdict: hitlVerdict,
        details: `${approved ? 'Approved' : 'Denied'} HITL action at (${x}, ${y}): ${check.reason}`,
      });
      replayTrace.push({
        stepIndex: replayTrace.length + 1,
        timestamp,
        url: page.url(),
        action: actionKind,
        verdict: hitlVerdict,
        reason: check.reason,
        coordinates: { x, y },
        viewport,
        thresholds: { ...thresholds },
        expectedSelector: check.expectedSelector,
        topHitSelector: check.topHitSelector,
        screenshotBase64,
        findings: lastScan?.scan.findings,
        diffLines: lastScan?.sanitized.diffLines,
        raycastStack: check.stack,
      });
      if (!approved) {
        throw new CuaShieldHitlDeniedError(check);
      }
    } else {
      auditLog.push({
        timestamp,
        url: page.url(),
        action: actionKind,
        verdict: check.verdict,
        details: `Allowed click at (${x}, ${y}) -> ${check.topHitSelector ?? 'unknown'}`,
      });
      replayTrace.push({
        stepIndex: replayTrace.length + 1,
        timestamp,
        url: page.url(),
        action: actionKind,
        verdict: check.verdict,
        reason: check.reason,
        coordinates: { x, y },
        viewport,
        thresholds: { ...thresholds },
        expectedSelector: check.expectedSelector,
        topHitSelector: check.topHitSelector,
        screenshotBase64,
        findings: lastScan?.scan.findings,
        diffLines: lastScan?.sanitized.diffLines,
        raycastStack: check.stack,
      });
    }

    await page.mouse.click(x, y, {
      button: options?.button,
      clickCount: options?.clickCount,
      delay: options?.delay,
    });

    return check;
  };

  const clickTarget = async (
    selector: string,
    options?: Omit<MouseClickOptions, 'expectedSelector'>
  ): Promise<RaycastResult> => {
    const box = await page.locator(selector).first().boundingBox();
    if (!box) {
      throw new Error(`[cuashield] Target selector "${selector}" has no visible bounding box`);
    }
    const cx = box.x + box.width / 2;
    const cy = box.y + box.height / 2;
    return guardedClick(cx, cy, { ...options, expectedSelector: selector }, 'clickTarget');
  };

  return {
    rawPage: page,
    policy: { ...policy, sanitizeMode },
    ensureProbeInjected,
    scan,
    observe,
    raycast,
    clickTarget,
    mouse: {
      click: (x, y, options) => guardedClick(x, y, options, 'click'),
    },
    getAuditLog: () => [...auditLog],
    getReplayTrace: () => [...replayTrace],
    getLastScan: () => lastScan,
    exportSarif: () => (lastScan ? toSarifReport(lastScan.scan, page.url()) : null),
    exportForensicJson: () =>
      lastScan ? toForensicJson(lastScan.scan, lastScan.sanitized, page.url()) : null,
    exportReplayBundle: () => toReplayBundleJson(replayTrace),
    exportReplayHtml: () => toReplayHtmlReport(replayTrace),
  };
}
