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
  toSarifReport,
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
  mouse: {
    click(x: number, y: number, options?: { button?: 'left' | 'right' | 'middle'; clickCount?: number; delay?: number }): Promise<void>;
  };
}

export interface GuardPolicy {
  thresholds?: Partial<PolicyThresholds>;
  sanitizeMode?: SanitizeOptions['mode'];
  rootSelector?: string;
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
  getLastScan(): { scan: DomScanResult; sanitized: SanitizedObservation } | null;
  exportSarif(): SarifLog | null;
  exportForensicJson(): string | null;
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
  const auditLog: AuditEntry[] = [];
  let lastScan: { scan: DomScanResult; sanitized: SanitizedObservation } | null = null;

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

    auditLog.push({
      timestamp: new Date().toISOString(),
      url: page.url(),
      action: 'scan',
      verdict: rawScan.verdict,
      details: `Scanned ${rawScan.scannedNodes} nodes (${rawScan.findings.length} findings) in ${rawScan.scanTimeMs}ms`,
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

  const guardedClick = async (x: number, y: number, options?: MouseClickOptions): Promise<RaycastResult> => {
    const check = await raycast(x, y, options?.expectedSelector);

    if (check.verdict === 'BLOCK_EXPLOIT') {
      policy.onSecurityAlert?.({ type: 'raycast', payload: check });
      auditLog.push({
        timestamp: new Date().toISOString(),
        url: page.url(),
        action: 'click',
        verdict: check.verdict,
        details: `Blocked click at (${x}, ${y}): ${check.reason}`,
      });
      throw new CuaShieldBlockedError(check);
    }

    if (check.verdict === 'REQUIRE_HITL') {
      policy.onSecurityAlert?.({ type: 'raycast', payload: check });
      const approved = policy.onHitlConfirm ? await policy.onHitlConfirm(check) : false;
      auditLog.push({
        timestamp: new Date().toISOString(),
        url: page.url(),
        action: 'click',
        verdict: approved ? 'ALLOW_HITL' : 'DENY_HITL',
        details: `${approved ? 'Approved' : 'Denied'} HITL action at (${x}, ${y}): ${check.reason}`,
      });
      if (!approved) {
        throw new CuaShieldHitlDeniedError(check);
      }
    } else {
      auditLog.push({
        timestamp: new Date().toISOString(),
        url: page.url(),
        action: 'click',
        verdict: check.verdict,
        details: `Allowed click at (${x}, ${y}) -> ${check.topHitSelector ?? 'unknown'}`,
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
    return guardedClick(cx, cy, { ...options, expectedSelector: selector });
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
      click: guardedClick,
    },
    getAuditLog: () => [...auditLog],
    getLastScan: () => lastScan,
    exportSarif: () => (lastScan ? toSarifReport(lastScan.scan, page.url()) : null),
    exportForensicJson: () =>
      lastScan ? toForensicJson(lastScan.scan, lastScan.sanitized, page.url()) : null,
  };
}
