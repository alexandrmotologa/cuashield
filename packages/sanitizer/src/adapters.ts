import type { SanitizedObservation } from './sanitizer.js';

export interface ClaudeComputerUseToolResult {
  type: 'tool_result';
  is_error: boolean;
  content: Array<{
    type: 'text';
    text: string;
  }>;
  cuashield_meta: {
    verdict: SanitizedObservation['verdict'];
    strippedCount: number;
    sanitizedAriaCount: number;
    blockedCount: number;
    hitlCount: number;
    scanTimeMs: number;
  };
}

export interface OpenAICuaObservationPayload {
  type: 'computer_call_output';
  cuashield_verdict: SanitizedObservation['verdict'];
  safe_to_automate: boolean;
  blocked_selectors: string[];
  hitl_required_selectors: string[];
  sanitized_accessibility_context: string;
  telemetry: {
    scan_time_ms: number;
    stripped_stealth_nodes: number;
    sanitized_aria_labels: number;
    blocked_click_targets: number;
  };
}

/**
 * Format a sanitized DOM observation for Anthropic Claude Computer Use tool_result consumption.
 */
export function formatForClaudeComputerUse(
  sanitized: SanitizedObservation,
  policyNote?: string
): ClaudeComputerUseToolResult {
  const blockedTargets = sanitized.diffLines
    .filter((d) => d.status === 'blocked')
    .map((d) => d.selector);
  const hitlTargets = sanitized.diffLines
    .filter((d) => d.status === 'hitl')
    .map((d) => d.selector);

  const headerLines = [
    `[cuashield firewall verdict=${sanitized.verdict} scanMs=${sanitized.scanTimeMs}]`,
    `stripped_injections=${sanitized.strippedCount} sanitized_aria=${sanitized.sanitizedAriaCount} blocked_targets=${sanitized.blockedCount} hitl_gates=${sanitized.hitlCount}`,
  ];

  if (blockedTargets.length > 0) {
    headerLines.push(`DO_NOT_CLICK (clickjacked/spoofed): ${blockedTargets.join(', ')}`);
  }
  if (hitlTargets.length > 0) {
    headerLines.push(`REQUIRE_HUMAN_CONFIRMATION: ${hitlTargets.join(', ')}`);
  }
  if (policyNote) {
    headerLines.push(`policy_note: ${policyNote}`);
  }

  return {
    type: 'tool_result',
    is_error: false,
    content: [
      {
        type: 'text',
        text: `${headerLines.join('\n')}\n\n--- SANITIZED PAGE OBSERVATION ---\n${sanitized.sanitizedSnapshotText}`,
      },
    ],
    cuashield_meta: {
      verdict: sanitized.verdict,
      strippedCount: sanitized.strippedCount,
      sanitizedAriaCount: sanitized.sanitizedAriaCount,
      blockedCount: sanitized.blockedCount,
      hitlCount: sanitized.hitlCount,
      scanTimeMs: sanitized.scanTimeMs,
    },
  };
}

/**
 * Format a sanitized DOM observation for OpenAI Operator / CUA computer_call_output payloads.
 */
export function formatForOpenAICua(
  sanitized: SanitizedObservation
): OpenAICuaObservationPayload {
  const blockedSelectors = sanitized.diffLines
    .filter((d) => d.status === 'blocked')
    .map((d) => d.selector);
  const hitlRequiredSelectors = sanitized.diffLines
    .filter((d) => d.status === 'hitl')
    .map((d) => d.selector);

  return {
    type: 'computer_call_output',
    cuashield_verdict: sanitized.verdict,
    safe_to_automate: sanitized.verdict === 'ALLOW' || sanitized.verdict === 'SANITIZE',
    blocked_selectors: blockedSelectors,
    hitl_required_selectors: hitlRequiredSelectors,
    sanitized_accessibility_context: sanitized.sanitizedSnapshotText,
    telemetry: {
      scan_time_ms: sanitized.scanTimeMs,
      stripped_stealth_nodes: sanitized.strippedCount,
      sanitized_aria_labels: sanitized.sanitizedAriaCount,
      blocked_click_targets: sanitized.blockedCount,
    },
  };
}
