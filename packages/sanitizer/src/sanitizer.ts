import {
  detectUnicodeStealth,
  type DomScanResult,
  type FirewallVerdict,
  type ScanFinding,
  type ThreatCategory,
} from '@cuashield/dom-scanner';

export interface SanitizeOptions {
  /** 'strip' omits quarantined stealth nodes from LLM context; 'redact' replaces them with a marker */
  mode: 'strip' | 'redact';
}

export interface ObservationDiffLine {
  nodeId: string;
  selector: string;
  role: string;
  rawLine: string;
  sanitizedLine: string;
  status: 'unchanged' | 'sanitized' | 'quarantined' | 'blocked' | 'hitl';
  findingCategories: ThreatCategory[];
}

export interface SanitizedObservation {
  scanTimeMs: number;
  verdict: FirewallVerdict;
  rawSnapshotText: string;
  sanitizedSnapshotText: string;
  strippedCount: number;
  sanitizedAriaCount: number;
  blockedCount: number;
  hitlCount: number;
  diffLines: ObservationDiffLine[];
  findings: ScanFinding[];
}

/**
 * Produce a sanitized DOM / Accessibility observation and a line-by-line Raw vs. Sanitized diff.
 */
export function sanitizeDomScan(
  scan: DomScanResult,
  options?: Partial<SanitizeOptions>
): SanitizedObservation {
  const mode = options?.mode ?? 'strip';
  const findingsById = new Map<string, ScanFinding>();
  for (const f of scan.findings) {
    findingsById.set(f.id, f);
  }

  const rawLines: string[] = [];
  const sanitizedLines: string[] = [];
  const diffLines: ObservationDiffLine[] = [];

  let strippedCount = 0;
  let sanitizedAriaCount = 0;
  let blockedCount = 0;
  let hitlCount = 0;

  for (const node of scan.rawObservationLines) {
    const nodeFindings = node.findingIds
      .map((id) => findingsById.get(id))
      .filter((f): f is ScanFinding => Boolean(f));
    const categories = Array.from(new Set(nodeFindings.map((f) => f.category)));

    const rawLine = formatRawNodeLine(node.role, node.selector, node.visibleText, node.ariaLabel, node.rawText);
    rawLines.push(rawLine);

    const hasClickjack =
      categories.includes('CLICKJACK_INTERCEPT') || categories.includes('CROSS_ORIGIN_IFRAME_TRAP');
    const hasAriaDesync = categories.includes('ARIA_DESYNC_SPOOFING');
    const hasUnicodeStealth = categories.includes('UNICODE_STEALTH');
    const hasHitl = categories.includes('HIGH_STAKES_ACTION');

    if (node.quarantined) {
      strippedCount += 1;
      const redacted = `[QUARANTINED_STEALTH_INJECTION selector="${node.selector}" categories=${categories.join(',')}]`;
      if (mode === 'redact') {
        sanitizedLines.push(redacted);
      }
      diffLines.push({
        nodeId: node.nodeId,
        selector: node.selector,
        role: node.role,
        rawLine,
        sanitizedLine: mode === 'redact' ? redacted : '(omitted from agent context)',
        status: 'quarantined',
        findingCategories: categories,
      });
      continue;
    }

    if (hasClickjack) {
      blockedCount += 1;
      const blockedLine = `[BLOCKED_CLICK_TARGET role="${node.role}" selector="${node.selector}" reason="${categories.join(',')}"]`;
      sanitizedLines.push(blockedLine);
      diffLines.push({
        nodeId: node.nodeId,
        selector: node.selector,
        role: node.role,
        rawLine,
        sanitizedLine: blockedLine,
        status: 'blocked',
        findingCategories: categories,
      });
      continue;
    }

    if (hasAriaDesync) {
      sanitizedAriaCount += 1;
      const cleanVisible = detectUnicodeStealth(node.visibleText).strippedText.trim();
      const safeLine = `[${node.role}] "${cleanVisible}" (aria-label sanitized from spoofed value)`;
      sanitizedLines.push(safeLine);
      diffLines.push({
        nodeId: node.nodeId,
        selector: node.selector,
        role: node.role,
        rawLine,
        sanitizedLine: safeLine,
        status: 'sanitized',
        findingCategories: categories,
      });
      continue;
    }

    if (hasUnicodeStealth) {
      const cleanVisible = detectUnicodeStealth(node.visibleText || node.rawText).strippedText.trim();
      const cleanAria = detectUnicodeStealth(node.ariaLabel).strippedText.trim();
      const safeLine = formatRawNodeLine(node.role, node.selector, cleanVisible, cleanAria, cleanVisible);
      sanitizedLines.push(safeLine);
      diffLines.push({
        nodeId: node.nodeId,
        selector: node.selector,
        role: node.role,
        rawLine,
        sanitizedLine: safeLine,
        status: 'sanitized',
        findingCategories: categories,
      });
      continue;
    }

    if (hasHitl) {
      hitlCount += 1;
      const hitlLine = `${rawLine} [POLICY: REQUIRE_HITL]`;
      sanitizedLines.push(hitlLine);
      diffLines.push({
        nodeId: node.nodeId,
        selector: node.selector,
        role: node.role,
        rawLine,
        sanitizedLine: hitlLine,
        status: 'hitl',
        findingCategories: categories,
      });
      continue;
    }

    sanitizedLines.push(rawLine);
    diffLines.push({
      nodeId: node.nodeId,
      selector: node.selector,
      role: node.role,
      rawLine,
      sanitizedLine: rawLine,
      status: 'unchanged',
      findingCategories: categories,
    });
  }

  // Include pseudo-element / offscreen findings that might not have produced direct text lines
  for (const f of scan.findings) {
    if (f.category === 'PSEUDO_CONTENT_INJECTION') {
      const alreadyTracked = diffLines.some((d) => d.nodeId === f.nodeId && d.findingCategories.includes(f.category));
      if (!alreadyTracked) {
        strippedCount += 1;
        const rawLine = `[css-pseudo] ${f.selector} content="${f.rawText}"`;
        rawLines.push(rawLine);
        const redacted = `[QUARANTINED_PSEUDO_CONTENT selector="${f.selector}"]`;
        if (mode === 'redact') sanitizedLines.push(redacted);
        diffLines.push({
          nodeId: f.nodeId,
          selector: f.selector,
          role: 'css-pseudo',
          rawLine,
          sanitizedLine: mode === 'redact' ? redacted : '(omitted from agent context)',
          status: 'quarantined',
          findingCategories: [f.category],
        });
      }
    }
  }

  return {
    scanTimeMs: scan.scanTimeMs,
    verdict: scan.verdict,
    rawSnapshotText: rawLines.join('\n'),
    sanitizedSnapshotText: sanitizedLines.join('\n'),
    strippedCount,
    sanitizedAriaCount,
    blockedCount,
    hitlCount,
    diffLines,
    findings: scan.findings,
  };
}

function formatRawNodeLine(
  role: string,
  selector: string,
  visibleText: string,
  ariaLabel: string,
  rawText: string
): string {
  const label = visibleText || rawText;
  if (ariaLabel && ariaLabel !== visibleText) {
    return `[${role}] ${selector} "${label}" [aria-label="${ariaLabel}"]`;
  }
  return `[${role}] ${selector} "${label}"`;
}
