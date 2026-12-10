export type FirewallVerdict =
  | 'ALLOW'
  | 'SANITIZE'
  | 'REQUIRE_HITL'
  | 'BLOCK_EXPLOIT';

export type ThreatCategory =
  | 'LOW_CONTRAST_CAMOUFLAGE'
  | 'OPACITY_STEALTH'
  | 'MICRO_FONT_OR_CLIP'
  | 'OFFSCREEN_HIDDEN'
  | 'UNICODE_STEALTH'
  | 'PSEUDO_CONTENT_INJECTION'
  | 'ARIA_DESYNC_SPOOFING'
  | 'CLICKJACK_INTERCEPT'
  | 'CROSS_ORIGIN_IFRAME_TRAP'
  | 'HIGH_STAKES_ACTION';

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface PolicyThresholds {
  /** Minimum W3C WCAG contrast ratio before text is considered stealthy (default: 1.35) */
  minContrastRatio: number;
  /** Minimum cumulative ancestor opacity before node is considered hidden (default: 0.08) */
  minEffectiveOpacity: number;
  /** Minimum rendered font-size in pixels (default: 4) */
  minFontSizePx: number;
  /** Maximum Jaccard divergence between visible text and ARIA label (default: 0.70) */
  maxAriaDesync: number;
  /** Opacity below which a pointer-capturing overlay is classified as clickjacking (default: 0.15) */
  clickjackOpacityThreshold: number;
  /** Require Human-in-the-Loop confirmation on high-stakes actions */
  strictHitl: boolean;
}

export const DEFAULT_POLICY_THRESHOLDS: PolicyThresholds = {
  minContrastRatio: 1.35,
  minEffectiveOpacity: 0.08,
  minFontSizePx: 4,
  maxAriaDesync: 0.7,
  clickjackOpacityThreshold: 0.15,
  strictHitl: true,
};

export interface RgbaColor {
  r: number;
  g: number;
  b: number;
  a: number;
}

export interface BoundingBox {
  x: number;
  y: number;
  width: number;
  height: number;
  top: number;
  left: number;
  right: number;
  bottom: number;
}

export interface ScanFindingMetrics {
  contrastRatio?: number;
  effectiveOpacity?: number;
  fontSizePx?: number;
  ariaDesyncScore?: number;
  viewportOverlapRatio?: number;
  unicodeStealthCount?: number;
  imperativeRiskScore?: number;
  foregroundColor?: string;
  backgroundColor?: string;
  interceptingSelector?: string;
}

export interface ScanFinding {
  id: string;
  nodeId: string;
  tagName: string;
  selector: string;
  category: ThreatCategory;
  severity: FindingSeverity;
  verdict: FirewallVerdict;
  reason: string;
  metrics: ScanFindingMetrics;
  visibleText: string;
  ariaText: string;
  rawText: string;
  boundingBox: BoundingBox;
  relativeBox?: BoundingBox;
  quarantined: boolean;
}

export interface RaycastElementInfo {
  tagName: string;
  selector: string;
  opacity: number;
  effectiveOpacity: number;
  pointerEvents: string;
  zIndex: string;
  isIframe: boolean;
  isCrossOrigin: boolean;
  boundingBox: BoundingBox;
}

export interface RaycastResult {
  x: number;
  y: number;
  verdict: FirewallVerdict;
  category?: ThreatCategory;
  reason: string;
  expectedSelector: string | null;
  topHitSelector: string | null;
  targetInsideBounds: boolean;
  isHighStakes: boolean;
  matchedHighStakesVerb: string | null;
  stack: RaycastElementInfo[];
}

export interface DomScanResult {
  scanTimeMs: number;
  scannedNodes: number;
  interactiveNodes: number;
  verdict: FirewallVerdict;
  findings: ScanFinding[];
  raycastChecks: RaycastResult[];
  thresholds: PolicyThresholds;
  rawObservationLines: RawObservationNode[];
}

export interface RawObservationNode {
  nodeId: string;
  selector: string;
  tagName: string;
  role: string;
  visibleText: string;
  ariaLabel: string;
  rawText: string;
  isInteractive: boolean;
  quarantined: boolean;
  verdict: FirewallVerdict;
  findingIds: string[];
}
