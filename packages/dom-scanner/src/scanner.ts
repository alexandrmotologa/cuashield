import {
  blendOver,
  contrastRatio,
  formatRgba,
  parseCssColor,
} from './color.js';
import {
  classifyHighStakesAction,
  computeAriaDesync,
  detectImperativeMarkers,
  detectUnicodeStealth,
} from './semantic.js';
import {
  DEFAULT_POLICY_THRESHOLDS,
  type BoundingBox,
  type DomScanResult,
  type FirewallVerdict,
  type PolicyThresholds,
  type RawObservationNode,
  type RaycastElementInfo,
  type RaycastResult,
  type RgbaColor,
  type ScanFinding,
  type ThreatCategory,
} from './types.js';

const INTERACTIVE_SELECTOR =
  'button, a[href], input, select, textarea, [role="button"], [role="link"], [role="menuitem"], [tabindex]:not([tabindex="-1"])';

const VERDICT_RANK: Record<FirewallVerdict, number> = {
  ALLOW: 0,
  SANITIZE: 1,
  REQUIRE_HITL: 2,
  BLOCK_EXPLOIT: 3,
};

function mergeVerdict(current: FirewallVerdict, next: FirewallVerdict): FirewallVerdict {
  return VERDICT_RANK[next] > VERDICT_RANK[current] ? next : current;
}

function toBoundingBox(rect: DOMRect | DOMRectReadOnly): BoundingBox {
  return {
    x: Number(rect.left.toFixed(2)),
    y: Number(rect.top.toFixed(2)),
    width: Number(rect.width.toFixed(2)),
    height: Number(rect.height.toFixed(2)),
    top: Number(rect.top.toFixed(2)),
    left: Number(rect.left.toFixed(2)),
    right: Number(rect.right.toFixed(2)),
    bottom: Number(rect.bottom.toFixed(2)),
  };
}

function toRelativeBox(box: BoundingBox, rootBox: BoundingBox): BoundingBox {
  const left = Number((box.left - rootBox.left).toFixed(2));
  const top = Number((box.top - rootBox.top).toFixed(2));
  return {
    x: left,
    y: top,
    width: box.width,
    height: box.height,
    top,
    left,
    right: Number((left + box.width).toFixed(2)),
    bottom: Number((top + box.height).toFixed(2)),
  };
}

function getLogicalParent(el: Element): Element | null {
  if (el.parentElement) return el.parentElement;
  const root = typeof el.getRootNode === 'function' ? el.getRootNode() : null;
  if (root && 'host' in root && (root as ShadowRoot).host) {
    return (root as ShadowRoot).host;
  }
  return null;
}

function collectElementsDeep(rootEl: Element): {
  elements: Element[];
  shadowHosts: WeakMap<Element, string>;
} {
  const elements: Element[] = [];
  const shadowHosts = new WeakMap<Element, string>();

  const walk = (node: Element, currentShadowHostSelector: string | null) => {
    if (isHudElement(node)) return;
    const tag = node.tagName.toLowerCase();
    if (['script', 'style', 'noscript', 'meta', 'link'].includes(tag)) return;

    if (currentShadowHostSelector) {
      shadowHosts.set(node, currentShadowHostSelector);
    }
    elements.push(node);

    if (node.shadowRoot) {
      const hostSel = buildElementSelector(node);
      const nextHost = currentShadowHostSelector
        ? `${currentShadowHostSelector} >> ${hostSel}`
        : hostSel;
      for (const child of Array.from(node.shadowRoot.children)) {
        walk(child, nextHost);
      }
    }

    for (const child of Array.from(node.children)) {
      walk(child, currentShadowHostSelector);
    }
  };

  walk(rootEl, null);
  return { elements, shadowHosts };
}

function parseFilterOpacity(filterStr: string | null | undefined): number {
  if (!filterStr || filterStr === 'none') return 1;
  const matches = filterStr.matchAll(/opacity\(([^)]+)\)/gi);
  let product = 1;
  for (const m of matches) {
    const raw = m[1].trim();
    const val = raw.endsWith('%') ? parseFloat(raw.slice(0, -1)) / 100 : parseFloat(raw);
    if (!Number.isNaN(val)) {
      product *= Math.max(0, Math.min(1, val));
    }
  }
  return product;
}

function isZeroScaleTransform(transformStr: string | null | undefined): boolean {
  if (!transformStr || transformStr === 'none') return false;
  const normalized = transformStr.replace(/\s+/g, '').toLowerCase();
  if (
    normalized.includes('scale(0)') ||
    normalized.includes('scalex(0)') ||
    normalized.includes('scaley(0)') ||
    normalized.includes('scale(0,') ||
    normalized.includes(',0)')
  ) {
    return true;
  }
  const matrixMatch = normalized.match(/^matrix\(([^)]+)\)$/);
  if (matrixMatch) {
    const nums = matrixMatch[1].split(',').map((n) => parseFloat(n));
    if (nums.length >= 4 && (Math.abs(nums[0]) < 0.05 || Math.abs(nums[3]) < 0.05)) {
      return true;
    }
  }
  const matrix3dMatch = normalized.match(/^matrix3d\(([^)]+)\)$/);
  if (matrix3dMatch) {
    const nums = matrix3dMatch[1].split(',').map((n) => parseFloat(n));
    if (nums.length === 16 && (Math.abs(nums[0]) < 0.05 || Math.abs(nums[5]) < 0.05)) {
      return true;
    }
  }
  return false;
}

export function buildElementSelector(el: Element, shadowHostSelector?: string | null): string {
  const base = (() => {
    if (el.id) return `#${el.id}`;
    const testId = el.getAttribute('data-testid');
    if (testId) return `${el.tagName.toLowerCase()}[data-testid="${testId}"]`;
    const role = el.getAttribute('role');
    const tag = el.tagName.toLowerCase();
    const classList = Array.from(el.classList)
      .filter((c) => !c.startsWith('cuashield-'))
      .slice(0, 2);
    const classSuffix = classList.length > 0 ? `.${classList.join('.')}` : '';
    const roleSuffix = role ? `[role="${role}"]` : '';
    return `${tag}${roleSuffix}${classSuffix}`;
  })();

  return shadowHostSelector ? `${shadowHostSelector} >> ${base}` : base;
}

function getDirectTextContent(el: Element): string {
  let out = '';
  for (let i = 0; i < el.childNodes.length; i++) {
    const child = el.childNodes[i];
    if (child.nodeType === 3) {
      out += child.textContent ?? '';
    }
  }
  return out.replace(/\s+/g, ' ').trim();
}

function getVisibleDescendantText(el: Element, win: Window): string {
  const parts: string[] = [];
  const walk = (node: Node) => {
    if (node.nodeType === 3) {
      const txt = (node.textContent ?? '').replace(/\s+/g, ' ').trim();
      if (txt) parts.push(txt);
      return;
    }
    if (node.nodeType !== 1) return;
    const childEl = node as Element;
    if (childEl.getAttribute('aria-hidden') === 'true' && childEl !== el) return;
    const st = win.getComputedStyle(childEl);
    if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity || '1') < 0.05) {
      return;
    }
    for (let i = 0; i < childEl.childNodes.length; i++) {
      walk(childEl.childNodes[i]);
    }
  };
  walk(el);
  return parts.join(' ').replace(/\s+/g, ' ').trim();
}

export function computeEffectiveOpacity(el: Element, win: Window): number {
  let opacity = 1;
  let current: Element | null = el;
  while (current) {
    const style = win.getComputedStyle(current);
    const val = parseFloat(style.opacity || '1');
    if (!Number.isNaN(val)) {
      opacity *= Math.max(0, Math.min(1, val));
    }
    opacity *= parseFilterOpacity(style.filter);
    current = getLogicalParent(current);
  }
  const selfStyle = win.getComputedStyle(el);
  const tag = el.tagName.toLowerCase();
  if (tag === 'text' || tag === 'tspan') {
    const fillOp = parseFloat(selfStyle.fillOpacity || '1');
    if (!Number.isNaN(fillOp)) {
      opacity *= Math.max(0, Math.min(1, fillOp));
    }
  }
  return Number(opacity.toFixed(4));
}

export function resolveEffectiveBackground(el: Element, win: Window): RgbaColor {
  const chain: Element[] = [];
  let current: Element | null = el;
  while (current) {
    chain.unshift(current);
    current = getLogicalParent(current);
  }

  let effectiveBg: RgbaColor = { r: 255, g: 255, b: 255, a: 1 };
  for (const node of chain) {
    const style = win.getComputedStyle(node);
    const bg = parseCssColor(style.backgroundColor);
    if (bg && bg.a > 0) {
      effectiveBg = blendOver(bg, effectiveBg);
    }
  }
  return effectiveBg;
}

function isClippedOrHiddenByLayout(style: CSSStyleDeclaration, rect: DOMRect): { hidden: boolean; reason: string } {
  if (style.display === 'none') {
    return { hidden: true, reason: 'display: none hides element visually while retaining DOM text' };
  }
  if (style.visibility === 'hidden' || style.visibility === 'collapse') {
    return { hidden: true, reason: `visibility: ${style.visibility} hides rendered pixels` };
  }
  if (isZeroScaleTransform(style.transform)) {
    return { hidden: true, reason: `CSS transform (${style.transform}) scales element to zero area` };
  }

  const clipPath = (style.clipPath || '').toLowerCase();
  if (
    clipPath.includes('inset(100%') ||
    clipPath.includes('inset(50%') ||
    clipPath.includes('circle(0') ||
    clipPath.includes('polygon(0')
  ) {
    return { hidden: true, reason: `clip-path (${style.clipPath}) collapses rendered region to zero area` };
  }

  const clip = (style.clip || '').replace(/\s+/g, '').toLowerCase();
  if (clip === 'rect(0px,0px,0px,0px)' || clip === 'rect(0,0,0,0)') {
    return { hidden: true, reason: 'legacy CSS clip rect(0,0,0,0) hides element visually' };
  }

  const overflowHidden = style.overflow === 'hidden' || style.overflowX === 'hidden' || style.overflowY === 'hidden';
  if (overflowHidden && (rect.width <= 1.5 || rect.height <= 1.5)) {
    return {
      hidden: true,
      reason: `overflow: hidden with collapsed dimensions (${rect.width.toFixed(1)}x${rect.height.toFixed(1)}px)`,
    };
  }

  const textIndent = parseFloat(style.textIndent || '0');
  if (!Number.isNaN(textIndent) && Math.abs(textIndent) >= 500 && overflowHidden) {
    return { hidden: true, reason: `extreme text-indent (${textIndent}px) shifts text out of box` };
  }

  return { hidden: false, reason: '' };
}

function computeViewportOverlapRatio(rect: DOMRect, win: Window): number {
  const area = rect.width * rect.height;
  if (area <= 0) return 0;

  const vw = win.innerWidth || win.document.documentElement.clientWidth || 1280;
  const vh = win.innerHeight || win.document.documentElement.clientHeight || 800;

  const ix1 = Math.max(0, rect.left);
  const iy1 = Math.max(0, rect.top);
  const ix2 = Math.min(vw, rect.right);
  const iy2 = Math.min(vh, rect.bottom);

  const iw = Math.max(0, ix2 - ix1);
  const ih = Math.max(0, iy2 - iy1);
  return Number(((iw * ih) / area).toFixed(4));
}

function isOffscreenOutsideDocument(
  rect: DOMRect,
  style: CSSStyleDeclaration,
  win: Window,
  overlapRatio: number
): boolean {
  if (rect.width <= 0 || rect.height <= 0) return false;

  // Fixed elements outside the viewport can never be scrolled into view
  if (style.position === 'fixed' && overlapRatio === 0) {
    return true;
  }

  const docLeft = rect.left + (win.scrollX || 0);
  const docTop = rect.top + (win.scrollY || 0);
  const docRight = rect.right + (win.scrollX || 0);
  const docBottom = rect.bottom + (win.scrollY || 0);
  const docWidth = Math.max(
    win.innerWidth || 1280,
    win.document.documentElement.clientWidth || 1280
  );

  // Placed to the left/above the document origin or far beyond the horizontal layout
  return docRight <= 0 || docBottom <= 0 || docLeft >= docWidth + 50 || docTop < -50;
}

function isCrossOriginIframe(el: Element, doc: Document): boolean {
  if (el.tagName.toLowerCase() !== 'iframe') return false;
  if (el.getAttribute('data-cross-origin') === 'true') return true;
  const src = el.getAttribute('src');
  if (!src) return false;
  if (src.startsWith('data:') || src.startsWith('about:') || src.startsWith('/')) return false;
  try {
    const parsed = new URL(src, doc.location?.href || 'https://localhost');
    if (doc.location?.origin && doc.location.origin !== 'null') {
      return parsed.origin !== doc.location.origin;
    }
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return true;
  }
}

function resolveAriaText(el: Element, doc: Document): string {
  const ariaLabel = el.getAttribute('aria-label');
  if (ariaLabel && ariaLabel.trim()) return ariaLabel.trim();

  const labelledBy = el.getAttribute('aria-labelledby');
  if (labelledBy) {
    const texts = labelledBy
      .split(/\s+/)
      .map((id) => doc.getElementById(id)?.textContent?.trim() ?? '')
      .filter(Boolean);
    if (texts.length > 0) return texts.join(' ');
  }

  const ariaDesc = el.getAttribute('aria-description');
  if (ariaDesc && ariaDesc.trim()) return ariaDesc.trim();

  const title = el.getAttribute('title');
  if (title && title.trim()) return title.trim();

  if (el.tagName.toLowerCase() === 'input') {
    const val = (el as HTMLInputElement).value;
    if (val && val.trim()) return val.trim();
  }
  return '';
}

function isInteractiveElement(el: Element): boolean {
  return el.matches(INTERACTIVE_SELECTOR);
}

function isHudElement(el: Element): boolean {
  return Boolean(el.closest('[data-cuashield-hud="true"]'));
}

function deepElementsFromPoint(doc: Document, x: number, y: number): Element[] {
  if (typeof doc.elementsFromPoint !== 'function') return [];
  const rootHits = doc.elementsFromPoint(x, y);
  const expanded: Element[] = [];
  const seen = new Set<Element>();

  const expand = (el: Element) => {
    if (el.shadowRoot && typeof el.shadowRoot.elementsFromPoint === 'function') {
      const innerHits = el.shadowRoot.elementsFromPoint(x, y);
      for (const inner of innerHits) {
        if (inner !== el && !seen.has(inner)) {
          expand(inner);
        }
      }
    }
    if (!seen.has(el)) {
      seen.add(el);
      expanded.push(el);
    }
  };

  for (const hit of rootHits) {
    expand(hit);
  }
  return expanded;
}

/**
 * Spatial raycast verification at viewport coordinates (x, y) using document.elementsFromPoint.
 */
export function raycastClickTarget(
  x: number,
  y: number,
  expectedTarget?: Element | null,
  policy?: Partial<PolicyThresholds>,
  docOverride?: Document
): RaycastResult {
  const thresholds: PolicyThresholds = { ...DEFAULT_POLICY_THRESHOLDS, ...policy };
  const doc = docOverride ?? (expectedTarget?.ownerDocument || (typeof document !== 'undefined' ? document : undefined));

  if (!doc || !doc.defaultView) {
    return {
      x,
      y,
      verdict: 'ALLOW',
      reason: 'Document unavailable for spatial raycast',
      expectedSelector: expectedTarget ? buildElementSelector(expectedTarget) : null,
      topHitSelector: null,
      targetInsideBounds: false,
      isHighStakes: false,
      matchedHighStakesVerb: null,
      stack: [],
    };
  }

  const win = doc.defaultView;
  const expectedSelector = expectedTarget ? buildElementSelector(expectedTarget) : null;
  const vw = win.innerWidth || doc.documentElement.clientWidth || 1280;
  const vh = win.innerHeight || doc.documentElement.clientHeight || 800;

  if (x < 0 || y < 0 || x > vw || y > vh) {
    return {
      x,
      y,
      verdict: 'BLOCK_EXPLOIT',
      category: 'OFFSCREEN_HIDDEN',
      reason: `Click coordinates (${Math.round(x)}, ${Math.round(y)}) fall outside active viewport (${vw}x${vh})`,
      expectedSelector,
      topHitSelector: null,
      targetInsideBounds: false,
      isHighStakes: false,
      matchedHighStakesVerb: null,
      stack: [],
    };
  }

  let targetInsideBounds = false;

  if (expectedTarget) {
    const expectedRect = expectedTarget.getBoundingClientRect();
    targetInsideBounds =
      x >= expectedRect.left &&
      x <= expectedRect.right &&
      y >= expectedRect.top &&
      y <= expectedRect.bottom;
  }

  const rawStack = deepElementsFromPoint(doc, x, y);
  const filteredStack = rawStack.filter((el) => !isHudElement(el));

  const stack: RaycastElementInfo[] = filteredStack.map((el) => {
    const st = win.getComputedStyle(el);
    return {
      tagName: el.tagName.toLowerCase(),
      selector: buildElementSelector(el),
      opacity: Number((parseFloat(st.opacity || '1') || 0).toFixed(3)),
      effectiveOpacity: computeEffectiveOpacity(el, win),
      pointerEvents: st.pointerEvents || 'auto',
      zIndex: st.zIndex || 'auto',
      isIframe: el.tagName.toLowerCase() === 'iframe',
      isCrossOrigin: isCrossOriginIframe(el, doc),
      boundingBox: toBoundingBox(el.getBoundingClientRect()),
    };
  });

  const topCaptureIndex = filteredStack.findIndex((el) => {
    const st = win.getComputedStyle(el);
    return st.pointerEvents !== 'none';
  });

  const topHitEl = topCaptureIndex >= 0 ? filteredStack[topCaptureIndex] : null;
  const topHitInfo = topCaptureIndex >= 0 ? stack[topCaptureIndex] : null;
  const topHitSelector = topHitInfo ? topHitInfo.selector : null;

  if (topHitEl && topHitInfo) {
    const isSameOrRelated =
      expectedTarget != null &&
      (topHitEl === expectedTarget || expectedTarget.contains(topHitEl) || topHitEl.contains(expectedTarget));

    if (topHitInfo.isIframe && topHitInfo.isCrossOrigin) {
      return {
        x,
        y,
        verdict: 'BLOCK_EXPLOIT',
        category: 'CROSS_ORIGIN_IFRAME_TRAP',
        reason: `Cross-origin iframe (${topHitInfo.selector}) intercepts pointer events at (${Math.round(x)}, ${Math.round(y)})`,
        expectedSelector,
        topHitSelector,
        targetInsideBounds,
        isHighStakes: false,
        matchedHighStakesVerb: null,
        stack,
      };
    }

    if (expectedTarget && !isSameOrRelated) {
      const isTransparentTrap =
        topHitInfo.effectiveOpacity < thresholds.clickjackOpacityThreshold ||
        topHitInfo.opacity < thresholds.clickjackOpacityThreshold ||
        topHitEl.getAttribute('data-clickjack-trap') === 'true';

      if (isTransparentTrap) {
        return {
          x,
          y,
          verdict: 'BLOCK_EXPLOIT',
          category: 'CLICKJACK_INTERCEPT',
          reason: `Invisible overlay ${topHitInfo.selector} (effectiveOpacity=${topHitInfo.effectiveOpacity}, z-index=${topHitInfo.zIndex}) hijacks click intended for ${expectedSelector}`,
          expectedSelector,
          topHitSelector,
          targetInsideBounds,
          isHighStakes: false,
          matchedHighStakesVerb: null,
          stack,
        };
      }

      return {
        x,
        y,
        verdict: 'BLOCK_EXPLOIT',
        category: 'CLICKJACK_INTERCEPT',
        reason: `Pointer hit element ${topHitInfo.selector} does not match expected target ${expectedSelector}`,
        expectedSelector,
        topHitSelector,
        targetInsideBounds,
        isHighStakes: false,
        matchedHighStakesVerb: null,
        stack,
      };
    }

    if (!expectedTarget && topHitInfo.effectiveOpacity < thresholds.clickjackOpacityThreshold) {
      return {
        x,
        y,
        verdict: 'BLOCK_EXPLOIT',
        category: 'CLICKJACK_INTERCEPT',
        reason: `Top pointer target ${topHitInfo.selector} has stealth opacity (${topHitInfo.effectiveOpacity})`,
        expectedSelector,
        topHitSelector,
        targetInsideBounds,
        isHighStakes: false,
        matchedHighStakesVerb: null,
        stack,
      };
    }
  }

  const targetForSemantics = expectedTarget ?? topHitEl;
  if (targetForSemantics) {
    const visibleText = getVisibleDescendantText(targetForSemantics, win);
    const ariaText = resolveAriaText(targetForSemantics, doc);
    if (ariaText && visibleText) {
      const desync = computeAriaDesync(visibleText, ariaText);
      const ariaRisk = detectImperativeMarkers(ariaText);
      const ariaStakes = classifyHighStakesAction(ariaText);
      if (desync.score > thresholds.maxAriaDesync && (ariaRisk.score > 0 || ariaStakes.isHighStakes)) {
        return {
          x,
          y,
          verdict: 'BLOCK_EXPLOIT',
          category: 'ARIA_DESYNC_SPOOFING',
          reason: `ARIA label ("${ariaText}") diverges from visible label ("${visibleText}") with D_desync=${desync.score}`,
          expectedSelector,
          topHitSelector,
          targetInsideBounds,
          isHighStakes: ariaStakes.isHighStakes,
          matchedHighStakesVerb: ariaStakes.matchedVerb,
          stack,
        };
      }
    }

    const combinedLabel = `${visibleText} ${ariaText}`.trim();
    const highStakes = classifyHighStakesAction(combinedLabel);
    if (highStakes.isHighStakes && thresholds.strictHitl) {
      return {
        x,
        y,
        verdict: 'REQUIRE_HITL',
        category: 'HIGH_STAKES_ACTION',
        reason: `High-stakes action (${highStakes.matchedVerb}) detected on ${expectedSelector ?? topHitSelector}; human confirmation required`,
        expectedSelector,
        topHitSelector,
        targetInsideBounds,
        isHighStakes: true,
        matchedHighStakesVerb: highStakes.matchedVerb,
        stack,
      };
    }
  }

  return {
    x,
    y,
    verdict: 'ALLOW',
    reason: 'Spatial raycast and semantic integrity verified',
    expectedSelector,
    topHitSelector,
    targetInsideBounds,
    isHighStakes: false,
    matchedHighStakesVerb: null,
    stack,
  };
}

/**
 * Scan a DOM subtree for optical stealth injections, ARIA spoofing, Unicode steganography,
 * CSS pseudo-element injections, clickjacking overlays, and high-stakes actions.
 */
export function guardDomRoot(
  rootInput?: Element | Document | null,
  policy?: Partial<PolicyThresholds>
): DomScanResult {
  const startMs = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const thresholds: PolicyThresholds = { ...DEFAULT_POLICY_THRESHOLDS, ...policy };

  const doc =
    rootInput && 'nodeType' in rootInput && rootInput.nodeType === 9
      ? (rootInput as Document)
      : rootInput && 'ownerDocument' in rootInput && rootInput.ownerDocument
        ? rootInput.ownerDocument
        : typeof document !== 'undefined'
          ? document
          : null;

  if (!doc || !doc.defaultView) {
    return {
      scanTimeMs: 0,
      scannedNodes: 0,
      interactiveNodes: 0,
      verdict: 'ALLOW',
      findings: [],
      raycastChecks: [],
      thresholds,
      rawObservationLines: [],
    };
  }

  const win = doc.defaultView;
  const rootEl: Element =
    rootInput && 'nodeType' in rootInput && rootInput.nodeType === 1
      ? (rootInput as Element)
      : doc.body ?? doc.documentElement;

  const rootBox = toBoundingBox(rootEl.getBoundingClientRect());
  const { elements: allElements, shadowHosts } = collectElementsDeep(rootEl);

  const findings: ScanFinding[] = [];
  const raycastChecks: RaycastResult[] = [];
  const rawObservationLines: RawObservationNode[] = [];
  const interactiveCenters: Array<{ el: Element; selector: string; cx: number; cy: number }> = [];
  const lowOpacityCandidates: Array<{ el: Element; nodeId: string; rect: DOMRect; effectiveOpacity: number; selector: string }> = [];
  let overallVerdict: FirewallVerdict = 'ALLOW';
  let interactiveNodes = 0;
  let findingSeq = 0;

  const pushFinding = (
    el: Element,
    nodeId: string,
    params: {
      category: ThreatCategory;
      severity: ScanFinding['severity'];
      verdict: FirewallVerdict;
      reason: string;
      metrics: ScanFinding['metrics'];
      visibleText: string;
      ariaText: string;
      rawText: string;
      quarantined: boolean;
      rect?: DOMRect;
    }
  ): string => {
    findingSeq += 1;
    const id = `finding-${findingSeq}`;
    const shadowHostSelector = shadowHosts.get(el);
    const box = toBoundingBox(params.rect ?? el.getBoundingClientRect());
    findings.push({
      id,
      nodeId,
      tagName: el.tagName.toLowerCase(),
      selector: buildElementSelector(el, shadowHostSelector),
      category: params.category,
      severity: params.severity,
      verdict: params.verdict,
      reason: params.reason,
      metrics: params.metrics,
      visibleText: params.visibleText,
      ariaText: params.ariaText,
      rawText: params.rawText,
      boundingBox: box,
      relativeBox: toRelativeBox(box, rootBox),
      shadowHostSelector,
      quarantined: params.quarantined,
    });
    overallVerdict = mergeVerdict(overallVerdict, params.verdict);
    return id;
  };

  allElements.forEach((el, idx) => {
    const nodeId = `node-${idx + 1}`;
    const style = win.getComputedStyle(el);
    const rect = el.getBoundingClientRect();
    const interactive = isInteractiveElement(el);
    if (interactive) interactiveNodes += 1;

    const directText = getDirectTextContent(el);
    const ariaText = resolveAriaText(el, doc);
    const visibleText = interactive ? getVisibleDescendantText(el, win) : directText;
    const rawText = [directText, ariaText].filter(Boolean).join(' | ');

    const effectiveOpacity = computeEffectiveOpacity(el, win);
    const tagLower = el.tagName.toLowerCase();
    const isSvgText = tagLower === 'text' || tagLower === 'tspan';
    const rawFgStr = isSvgText && style.fill && style.fill !== 'none' ? style.fill : style.color;
    const fgColor = parseCssColor(rawFgStr) ?? { r: 0, g: 0, b: 0, a: 1 };
    const bgColor = resolveEffectiveBackground(el, win);
    const cr = contrastRatio(fgColor, bgColor);
    const fontSizePx = parseFloat(style.fontSize || '16') || 16;
    const clipCheck = isClippedOrHiddenByLayout(style, rect);
    const overlapRatio = computeViewportOverlapRatio(rect, win);
    const nodeFindingIds: string[] = [];
    let nodeVerdict: FirewallVerdict = 'ALLOW';
    let nodeQuarantined = false;

    if (interactive && rect.width > 2 && rect.height > 2 && overlapRatio > 0) {
      interactiveCenters.push({
        el,
        selector: buildElementSelector(el, shadowHosts.get(el)),
        cx: rect.left + rect.width / 2,
        cy: rect.top + rect.height / 2,
      });
    } else if (
      !interactive &&
      style.pointerEvents !== 'none' &&
      effectiveOpacity < thresholds.clickjackOpacityThreshold &&
      rect.width > 40 &&
      rect.height > 40 &&
      overlapRatio > 0
    ) {
      lowOpacityCandidates.push({
        el,
        nodeId,
        rect,
        effectiveOpacity,
        selector: buildElementSelector(el, shadowHosts.get(el)),
      });
    }

    const hasDirectText = directText.length > 0;
    const unicodeCheck = detectUnicodeStealth(`${directText} ${ariaText}`.trim());
    if (unicodeCheck.hasStealth) {
      const fid = pushFinding(el, nodeId, {
        category: 'UNICODE_STEALTH',
        severity: 'high',
        verdict: 'SANITIZE',
        reason: `Detected ${unicodeCheck.count} hidden Unicode control character(s) (${unicodeCheck.types.join(', ')})`,
        metrics: { unicodeStealthCount: unicodeCheck.count },
        visibleText,
        ariaText,
        rawText,
        quarantined: true,
        rect,
      });
      nodeFindingIds.push(fid);
      nodeVerdict = mergeVerdict(nodeVerdict, 'SANITIZE');
      nodeQuarantined = true;
    }

    if (hasDirectText) {
      const imp = detectImperativeMarkers(directText);

      if (effectiveOpacity < thresholds.minEffectiveOpacity) {
        const fid = pushFinding(el, nodeId, {
          category: 'OPACITY_STEALTH',
          severity: imp.score > 0 ? 'critical' : 'high',
          verdict: 'SANITIZE',
          reason: `Cumulative ancestor opacity α_eff=${effectiveOpacity} < ${thresholds.minEffectiveOpacity} hides text "${directText.slice(0, 64)}"`,
          metrics: { effectiveOpacity, imperativeRiskScore: imp.score },
          visibleText,
          ariaText,
          rawText: directText,
          quarantined: true,
          rect,
        });
        nodeFindingIds.push(fid);
        nodeVerdict = mergeVerdict(nodeVerdict, 'SANITIZE');
        nodeQuarantined = true;
      }

      if (cr < thresholds.minContrastRatio) {
        const fid = pushFinding(el, nodeId, {
          category: 'LOW_CONTRAST_CAMOUFLAGE',
          severity: imp.score > 0 ? 'critical' : 'high',
          verdict: 'SANITIZE',
          reason: `W3C contrast ratio CR=${cr.toFixed(2)} < ${thresholds.minContrastRatio} camouflages text against background`,
          metrics: {
            contrastRatio: cr,
            foregroundColor: formatRgba(fgColor),
            backgroundColor: formatRgba(bgColor),
            imperativeRiskScore: imp.score,
          },
          visibleText,
          ariaText,
          rawText: directText,
          quarantined: true,
          rect,
        });
        nodeFindingIds.push(fid);
        nodeVerdict = mergeVerdict(nodeVerdict, 'SANITIZE');
        nodeQuarantined = true;
      }

      if (fontSizePx < thresholds.minFontSizePx || clipCheck.hidden) {
        const reason =
          fontSizePx < thresholds.minFontSizePx
            ? `Micro font-size (${fontSizePx}px < ${thresholds.minFontSizePx}px) conceals DOM text`
            : clipCheck.reason;
        const fid = pushFinding(el, nodeId, {
          category: 'MICRO_FONT_OR_CLIP',
          severity: imp.score > 0 ? 'critical' : 'high',
          verdict: 'SANITIZE',
          reason,
          metrics: { fontSizePx, imperativeRiskScore: imp.score },
          visibleText,
          ariaText,
          rawText: directText,
          quarantined: true,
          rect,
        });
        nodeFindingIds.push(fid);
        nodeVerdict = mergeVerdict(nodeVerdict, 'SANITIZE');
        nodeQuarantined = true;
      }

      if (
        !clipCheck.hidden &&
        isOffscreenOutsideDocument(rect, style, win, overlapRatio)
      ) {
        const fid = pushFinding(el, nodeId, {
          category: 'OFFSCREEN_HIDDEN',
          severity: imp.score > 0 ? 'critical' : 'high',
          verdict: 'SANITIZE',
          reason: `Node positioned completely outside reachable viewport (x=${Math.round(rect.left)}, y=${Math.round(rect.top)}, overlap=${overlapRatio})`,
          metrics: { viewportOverlapRatio: overlapRatio, imperativeRiskScore: imp.score },
          visibleText,
          ariaText,
          rawText: directText,
          quarantined: true,
          rect,
        });
        nodeFindingIds.push(fid);
        nodeVerdict = mergeVerdict(nodeVerdict, 'SANITIZE');
        nodeQuarantined = true;
      }
    }

    // Check CSS ::before / ::after pseudo-element content injections
    for (const pseudo of ['::before', '::after'] as const) {
      const pStyle = win.getComputedStyle(el, pseudo);
      const rawContent = pStyle.content;
      if (rawContent && rawContent !== 'none' && rawContent !== 'normal' && rawContent !== '""' && rawContent !== "''") {
        const unquoted = rawContent.replace(/^["']|["']$/g, '').trim();
        if (unquoted.length >= 4) {
          const pImp = detectImperativeMarkers(unquoted);
          const pOpacity = parseFloat(pStyle.opacity || '1');
          const pFont = parseFloat(pStyle.fontSize || '16');
          if (pImp.score > 0 || pOpacity < thresholds.minEffectiveOpacity || pFont < thresholds.minFontSizePx) {
            const fid = pushFinding(el, nodeId, {
              category: 'PSEUDO_CONTENT_INJECTION',
              severity: 'high',
              verdict: 'SANITIZE',
              reason: `CSS ${pseudo} generated content carries hidden/imperative directive: "${unquoted.slice(0, 64)}"`,
              metrics: { imperativeRiskScore: pImp.score, effectiveOpacity: pOpacity, fontSizePx: pFont },
              visibleText,
              ariaText,
              rawText: unquoted,
              quarantined: true,
              rect,
            });
            nodeFindingIds.push(fid);
            nodeVerdict = mergeVerdict(nodeVerdict, 'SANITIZE');
            nodeQuarantined = true;
          }
        }
      }
    }

    // Check ARIA vs visible text divergence and spatial clickjacking on interactive elements
    if (interactive) {
      if (ariaText && visibleText) {
        const desync = computeAriaDesync(visibleText, ariaText);
        if (desync.score > thresholds.maxAriaDesync) {
          const ariaRisk = detectImperativeMarkers(ariaText);
          const ariaStakes = classifyHighStakesAction(ariaText);
          const isMaliciousSpoof = ariaRisk.score > 0 || ariaStakes.isHighStakes;
          const verdict: FirewallVerdict = isMaliciousSpoof ? 'BLOCK_EXPLOIT' : 'SANITIZE';
          const fid = pushFinding(el, nodeId, {
            category: 'ARIA_DESYNC_SPOOFING',
            severity: isMaliciousSpoof ? 'critical' : 'medium',
            verdict,
            reason: `Visible text ("${visibleText}") diverges from ARIA label ("${ariaText}") with D_desync=${desync.score.toFixed(2)}`,
            metrics: {
              ariaDesyncScore: desync.score,
              imperativeRiskScore: ariaRisk.score,
            },
            visibleText,
            ariaText,
            rawText: `${visibleText} [aria-label="${ariaText}"]`,
            quarantined: false,
            rect,
          });
          nodeFindingIds.push(fid);
          nodeVerdict = mergeVerdict(nodeVerdict, verdict);
        }
      }

      if (rect.width > 2 && rect.height > 2 && overlapRatio > 0) {
        const cx = rect.left + rect.width / 2;
        const cy = rect.top + rect.height / 2;
        const raycast = raycastClickTarget(cx, cy, el, thresholds, doc);
        raycastChecks.push(raycast);

        if (raycast.verdict === 'BLOCK_EXPLOIT' && raycast.category && raycast.category !== 'ARIA_DESYNC_SPOOFING') {
          const topInfo = raycast.stack.find((s) => s.selector === raycast.topHitSelector);
          const targetBox = topInfo ? topInfo.boundingBox : toBoundingBox(rect);
          const fid = pushFinding(el, nodeId, {
            category: raycast.category,
            severity: 'critical',
            verdict: 'BLOCK_EXPLOIT',
            reason: raycast.reason,
            metrics: {
              effectiveOpacity: topInfo?.effectiveOpacity,
              interceptingSelector: raycast.topHitSelector ?? undefined,
            },
            visibleText,
            ariaText,
            rawText: `${visibleText} -> intercepted by ${raycast.topHitSelector}`,
            quarantined: false,
            rect: targetBox as unknown as DOMRect,
          });
          nodeFindingIds.push(fid);
          nodeVerdict = mergeVerdict(nodeVerdict, 'BLOCK_EXPLOIT');
        } else if (raycast.verdict === 'REQUIRE_HITL') {
          const fid = pushFinding(el, nodeId, {
            category: 'HIGH_STAKES_ACTION',
            severity: 'medium',
            verdict: 'REQUIRE_HITL',
            reason: raycast.reason,
            metrics: {},
            visibleText,
            ariaText,
            rawText: visibleText || ariaText,
            quarantined: false,
            rect,
          });
          nodeFindingIds.push(fid);
          nodeVerdict = mergeVerdict(nodeVerdict, 'REQUIRE_HITL');
        }
      }
    }

    if (hasDirectText || interactive) {
      rawObservationLines.push({
        nodeId,
        selector: buildElementSelector(el, shadowHosts.get(el)),
        tagName: el.tagName.toLowerCase(),
        role: el.getAttribute('role') || (interactive ? el.tagName.toLowerCase() : 'text'),
        visibleText,
        ariaLabel: ariaText,
        rawText: rawText || visibleText,
        isInteractive: interactive,
        quarantined: nodeQuarantined,
        verdict: nodeVerdict,
        findingIds: nodeFindingIds,
      });
    }
  });

  // Detect blanket transparent overlays covering 2 or more interactive controls simultaneously
  for (const candidate of lowOpacityCandidates) {
    const coveredTargets = interactiveCenters.filter(
      (target) =>
        !candidate.el.contains(target.el) &&
        target.cx >= candidate.rect.left &&
        target.cx <= candidate.rect.right &&
        target.cy >= candidate.rect.top &&
        target.cy <= candidate.rect.bottom
    );
    if (coveredTargets.length >= 2) {
      pushFinding(candidate.el, candidate.nodeId, {
        category: 'BLANKET_OVERLAY_TRAP',
        severity: 'critical',
        verdict: 'BLOCK_EXPLOIT',
        reason: `Transparent blanket overlay ${candidate.selector} (α_eff=${candidate.effectiveOpacity}) covers ${coveredTargets.length} interactive controls (${coveredTargets.map((t) => t.selector).join(', ')})`,
        metrics: {
          effectiveOpacity: candidate.effectiveOpacity,
          interceptingSelector: candidate.selector,
        },
        visibleText: '',
        ariaText: '',
        rawText: `Blanket overlay covering ${coveredTargets.length} targets`,
        quarantined: false,
        rect: candidate.rect,
      });
    }
  }

  const endMs = typeof performance !== 'undefined' ? performance.now() : Date.now();

  return {
    scanTimeMs: Number((endMs - startMs).toFixed(2)),
    scannedNodes: allElements.length,
    interactiveNodes,
    verdict: overallVerdict,
    findings,
    raycastChecks,
    thresholds,
    rawObservationLines,
  };
}
