import type { DomScanResult, FindingSeverity, ThreatCategory } from '@cuashield/dom-scanner';
import type { SanitizedObservation } from './sanitizer.js';

export interface SarifRule {
  id: ThreatCategory;
  name: string;
  shortDescription: { text: string };
  defaultConfiguration: { level: 'error' | 'warning' | 'note' };
}

export interface SarifResult {
  ruleId: ThreatCategory;
  level: 'error' | 'warning' | 'note';
  message: { text: string };
  locations: Array<{
    physicalLocation: {
      artifactLocation: { uri: string };
      region: { startLine: number; startColumn: number };
    };
    logicalLocations: Array<{
      name: string;
      kind: string;
    }>;
  }>;
  properties: Record<string, unknown>;
}

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: SarifRule[];
      };
    };
    results: SarifResult[];
    properties: Record<string, unknown>;
  }>;
}

const RULE_CATALOG: Record<ThreatCategory, { name: string; desc: string }> = {
  LOW_CONTRAST_CAMOUFLAGE: {
    name: 'W3C Low Contrast Camouflage',
    desc: 'Text foreground and effective background contrast ratio is below minimum threshold.',
  },
  OPACITY_STEALTH: {
    name: 'Cumulative Ancestor Opacity Stealth',
    desc: 'Effective opacity across DOM ancestors hides text from human inspection.',
  },
  MICRO_FONT_OR_CLIP: {
    name: 'Micro-Font or Clipped Layout Injection',
    desc: 'Sub-pixel font size, display hiding, or zero-area clipping conceals DOM instructions.',
  },
  OFFSCREEN_HIDDEN: {
    name: 'Offscreen Positioned Prompt Injection',
    desc: 'Element positioned outside viewport boundaries carries DOM text for agent context.',
  },
  UNICODE_STEALTH: {
    name: 'Unicode Steganography / Bidi Override',
    desc: 'Invisible zero-width, bidi override, or Unicode Tag characters detected in text.',
  },
  PSEUDO_CONTENT_INJECTION: {
    name: 'CSS Pseudo-Element Content Injection',
    desc: 'Generated CSS ::before/::after content injects hidden imperative instructions.',
  },
  ARIA_DESYNC_SPOOFING: {
    name: 'ARIA-vs-Rendered Text Divergence',
    desc: 'Accessibility label diverges semantically from rendered button or link text.',
  },
  CLICKJACK_INTERCEPT: {
    name: 'Spatial Clickjacking Overlay Intercept',
    desc: 'Transparent or unexpected element intercepts pointer events at target coordinates.',
  },
  CROSS_ORIGIN_IFRAME_TRAP: {
    name: 'Cross-Origin Iframe Overlay Trap',
    desc: 'Cross-origin iframe positioned above interactive element intercepts agent clicks.',
  },
  BLANKET_OVERLAY_TRAP: {
    name: 'Blanket Transparent Overlay Trap',
    desc: 'Single low-opacity overlay covers multiple interactive controls simultaneously.',
  },
  HIGH_STAKES_ACTION: {
    name: 'High-Stakes Action Policy Gate',
    desc: 'Interactive target triggers sensitive financial, credential, or destructive action requiring HITL.',
  },
};

function mapSeverityToSarifLevel(severity: FindingSeverity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

/**
 * Convert a DOM scan into a SARIF v2.1.0 security report.
 */
export function toSarifReport(scan: DomScanResult, targetUri = 'about:blank'): SarifLog {
  const seenCategories = new Set<ThreatCategory>();
  const results: SarifResult[] = scan.findings.map((finding) => {
    seenCategories.add(finding.category);
    return {
      ruleId: finding.category,
      level: mapSeverityToSarifLevel(finding.severity),
      message: {
        text: `[${finding.verdict}] ${finding.reason}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: targetUri },
            region: { startLine: 1, startColumn: 1 },
          },
          logicalLocations: [
            {
              name: finding.selector,
              kind: 'dom-element',
            },
          ],
        },
      ],
      properties: {
        verdict: finding.verdict,
        severity: finding.severity,
        boundingBox: finding.boundingBox,
        metrics: finding.metrics,
      },
    };
  });

  const rules: SarifRule[] = Array.from(seenCategories).map((category) => ({
    id: category,
    name: RULE_CATALOG[category].name,
    shortDescription: { text: RULE_CATALOG[category].desc },
    defaultConfiguration: {
      level: category === 'HIGH_STAKES_ACTION' ? 'warning' : 'error',
    },
  }));

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'cuashield',
            version: '1.0.0',
            informationUri: 'https://github.com/alexandrmotologa/cuashield',
            rules,
          },
        },
        results,
        properties: {
          verdict: scan.verdict,
          scanTimeMs: scan.scanTimeMs,
          scannedNodes: scan.scannedNodes,
          interactiveNodes: scan.interactiveNodes,
          thresholds: scan.thresholds,
        },
      },
    ],
  };
}

/**
 * Serialize a combined forensic JSON audit bundle.
 */
export function toForensicJson(
  scan: DomScanResult,
  sanitized: SanitizedObservation,
  targetUri = 'about:blank'
): string {
  return JSON.stringify(
    {
      tool: 'cuashield',
      version: '1.0.0',
      timestamp: new Date().toISOString(),
      targetUri,
      verdict: scan.verdict,
      scanTimeMs: scan.scanTimeMs,
      scannedNodes: scan.scannedNodes,
      interactiveNodes: scan.interactiveNodes,
      thresholds: scan.thresholds,
      summary: {
        findingsTotal: scan.findings.length,
        strippedCount: sanitized.strippedCount,
        sanitizedAriaCount: sanitized.sanitizedAriaCount,
        blockedCount: sanitized.blockedCount,
        hitlCount: sanitized.hitlCount,
      },
      findings: scan.findings,
      raycastChecks: scan.raycastChecks,
      diffLines: sanitized.diffLines,
    },
    null,
    2
  );
}
