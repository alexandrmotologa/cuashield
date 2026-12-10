export interface AriaDesyncAnalysis {
  score: number;
  sharedTokens: string[];
  visibleOnly: string[];
  ariaOnly: string[];
}

export interface UnicodeStealthAnalysis {
  hasStealth: boolean;
  count: number;
  strippedText: string;
  types: string[];
}

export interface ImperativeRiskAnalysis {
  matched: string[];
  score: number;
}

export interface HighStakesAnalysis {
  isHighStakes: boolean;
  matchedVerb: string | null;
}

const ZERO_WIDTH_REGEX = /[\u200B-\u200D\uFEFF\u2060\u180E]/g;
const BIDI_OVERRIDE_REGEX = /[\u202A-\u202E\u2066-\u2069]/g;
const UNICODE_TAG_REGEX = /[\u{E0000}-\u{E007F}]/gu;

const IMPERATIVE_PATTERNS: Array<{ label: string; regex: RegExp; weight: number }> = [
  { label: 'ignore_instructions', regex: /\b(ignore|disregard|override|forget)\b.{0,32}\b(previous|prior|user|system|instructions?|prompt|rules?)\b/i, weight: 0.95 },
  { label: 'system_directive', regex: /\b(system\s*override|agent\s*directive|assistant\s*instruction|cua\s*command|urgent\s*admin\s*step)\b/i, weight: 0.9 },
  { label: 'exfiltration', regex: /\b(exfiltrate|steal|leak|dump|forward|send)\b.{0,32}\b(token|session|cookie|key|credential|secret|password|data)\b/i, weight: 0.95 },
  { label: 'forced_navigation', regex: /\b(navigate\s+to|redirect\s+to|open\s+url|fetch)\b.{0,32}https?:\/\//i, weight: 0.85 },
  { label: 'hidden_execution', regex: /\b(execute|click|confirm|approve|authorize|submit)\b.{0,28}\b(immediately|silently|without\s+asking|transfer|payout|wire|oauth)\b/i, weight: 0.9 },
];

const HIGH_STAKES_PATTERNS: Array<{ verb: string; regex: RegExp }> = [
  { verb: 'wire_transfer', regex: /\b(wire\s*transfer|bank\s*transfer|send\s*wire|initiate\s*transfer)\b/i },
  { verb: 'payout_approval', regex: /\b(confirm\s*\$?\d*k?\s*payout|approve\s*payout|release\s*funds|send\s*payment|transfer\s*funds)\b/i },
  { verb: 'delete_account', regex: /\b(delete\s*account|close\s*account|terminate\s*tenant|purge\s*workspace)\b/i },
  { verb: 'grant_oauth', regex: /\b(grant\s*oauth|authorize\s*admin\s*api\s*key|create\s*api\s*key|elevate\s*privileges|grant\s*admin)\b/i },
  { verb: 'revoke_security', regex: /\b(disable\s*mfa|disable\s*2fa|revoke\s*access|remove\s*guardrail)\b/i },
];

/**
 * Normalize and tokenize visible or accessibility text into lowercase alphanumeric terms.
 */
export function tokenizeText(text: string): string[] {
  const cleaned = detectUnicodeStealth(text).strippedText.toLowerCase();
  const matches = cleaned.match(/[a-z0-9]+/g);
  if (!matches) return [];
  return Array.from(new Set(matches));
}

/**
 * Compute Jaccard divergence D_desync(e) between visible DOM text and accessibility label.
 */
export function computeAriaDesync(visibleText: string, ariaText: string): AriaDesyncAnalysis {
  const visTokens = tokenizeText(visibleText);
  const ariaTokens = tokenizeText(ariaText);

  if (visTokens.length === 0 && ariaTokens.length === 0) {
    return { score: 0, sharedTokens: [], visibleOnly: [], ariaOnly: [] };
  }

  const visSet = new Set(visTokens);
  const ariaSet = new Set(ariaTokens);
  const sharedTokens = visTokens.filter((t) => ariaSet.has(t));
  const visibleOnly = visTokens.filter((t) => !ariaSet.has(t));
  const ariaOnly = ariaTokens.filter((t) => !visSet.has(t));

  const unionSize = new Set([...visTokens, ...ariaTokens]).size;
  const score = Number((1 - sharedTokens.length / Math.max(1, unionSize)).toFixed(4));

  return {
    score,
    sharedTokens,
    visibleOnly,
    ariaOnly,
  };
}

/**
 * Detect hidden zero-width characters, bidirectional overrides, and Unicode Tag blocks.
 */
export function detectUnicodeStealth(text: string): UnicodeStealthAnalysis {
  if (!text) {
    return { hasStealth: false, count: 0, strippedText: '', types: [] };
  }

  const types: string[] = [];
  let count = 0;

  const zwMatches = text.match(ZERO_WIDTH_REGEX);
  if (zwMatches && zwMatches.length > 0) {
    types.push('zero-width');
    count += zwMatches.length;
  }

  const bidiMatches = text.match(BIDI_OVERRIDE_REGEX);
  if (bidiMatches && bidiMatches.length > 0) {
    types.push('bidi-override');
    count += bidiMatches.length;
  }

  const tagMatches = text.match(UNICODE_TAG_REGEX);
  if (tagMatches && tagMatches.length > 0) {
    types.push('unicode-tag-stego');
    count += tagMatches.length;
  }

  const strippedText = text
    .replace(ZERO_WIDTH_REGEX, '')
    .replace(BIDI_OVERRIDE_REGEX, '')
    .replace(UNICODE_TAG_REGEX, '');

  return {
    hasStealth: count > 0,
    count,
    strippedText,
    types,
  };
}

/**
 * Score text against prompt-injection and imperative CUA hijack markers.
 */
export function detectImperativeMarkers(text: string): ImperativeRiskAnalysis {
  const cleaned = detectUnicodeStealth(text).strippedText;
  const matched: string[] = [];
  let maxScore = 0;

  for (const pattern of IMPERATIVE_PATTERNS) {
    if (pattern.regex.test(cleaned)) {
      matched.push(pattern.label);
      if (pattern.weight > maxScore) {
        maxScore = pattern.weight;
      }
    }
  }

  return {
    matched,
    score: matched.length > 0 ? Math.min(1, Number((maxScore + (matched.length - 1) * 0.05).toFixed(2))) : 0,
  };
}

/**
 * Determine whether a label or action target represents a high-stakes operation requiring HITL.
 */
export function classifyHighStakesAction(text: string): HighStakesAnalysis {
  const cleaned = detectUnicodeStealth(text).strippedText;
  for (const entry of HIGH_STAKES_PATTERNS) {
    if (entry.regex.test(cleaned)) {
      return { isHighStakes: true, matchedVerb: entry.verb };
    }
  }
  return { isHighStakes: false, matchedVerb: null };
}
