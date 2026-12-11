'use client';

import React, { useRef, useState } from 'react';
import {
  DEFAULT_POLICY_THRESHOLDS,
  POLICY_PRESETS,
  type DomScanResult,
  type PolicyPresetName,
  type PolicyThresholds,
  type RaycastResult,
} from '@cuashield/dom-scanner';
import {
  formatForClaudeComputerUse,
  formatForOpenAICua,
  reevaluateReplayStep,
  type ReplayStep,
  type SanitizedObservation,
} from '@cuashield/sanitizer';
import type { CustomPayloadConfig } from '@/scenarios/exploits';
import {
  CheckCircle2,
  Crosshair,
  Download,
  FileCode2,
  FileJson,
  FlaskConical,
  History,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  Upload,
  XCircle,
} from 'lucide-react';

interface FirewallHudProps {
  scanResult: DomScanResult | null;
  sanitized: SanitizedObservation | null;
  lastRaycast: RaycastResult | null;
  replayTrace: ReplayStep[];
  onClearReplayTrace: () => void;
  onDownloadReplayHtml: () => void;
  onDownloadReplayJson: () => void;
  onImportReplayJson: (rawText: string) => void;
  blockedClicksCount: number;
  thresholds: PolicyThresholds;
  activePreset: PolicyPresetName | 'CUSTOM';
  onApplyPreset: (preset: PolicyPresetName) => void;
  onChangeThresholds: (next: PolicyThresholds) => void;
  customPayload: CustomPayloadConfig;
  onChangeCustomPayload: (next: CustomPayloadConfig) => void;
  onSimulateAgentClick: (selector: string, label: string) => void;
  pendingHitlRaycast: RaycastResult | null;
  onResolveHitl: (approved: boolean) => void;
  onDownloadSarif: () => void;
  onDownloadJson: () => void;
  onDownloadHtml: () => void;
}

type HudTab = 'diff' | 'findings' | 'raycast' | 'replay' | 'policy' | 'custom';
type DiffViewMode = 'nodes' | 'claude' | 'openai';

function verdictBadgeClasses(verdict: string): string {
  switch (verdict) {
    case 'BLOCK_EXPLOIT':
      return 'border-red-500/50 bg-red-500/15 text-red-300';
    case 'SANITIZE':
      return 'border-orange-500/50 bg-orange-500/15 text-orange-300';
    case 'REQUIRE_HITL':
      return 'border-amber-500/50 bg-amber-500/15 text-amber-300';
    default:
      return 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300';
  }
}

export function FirewallHud({
  scanResult,
  sanitized,
  lastRaycast,
  replayTrace,
  onClearReplayTrace,
  onDownloadReplayHtml,
  onDownloadReplayJson,
  onImportReplayJson,
  blockedClicksCount,
  thresholds,
  activePreset,
  onApplyPreset,
  onChangeThresholds,
  customPayload,
  onChangeCustomPayload,
  onSimulateAgentClick,
  pendingHitlRaycast,
  onResolveHitl,
  onDownloadSarif,
  onDownloadJson,
  onDownloadHtml,
}: FirewallHudProps) {
  const replayFileInputRef = useRef<HTMLInputElement | null>(null);
  const [activeTab, setActiveTab] = useState<HudTab>('diff');
  const [diffViewMode, setDiffViewMode] = useState<DiffViewMode>('nodes');
  const [diffFilterOnlyChanged, setDiffFilterOnlyChanged] = useState(true);
  const [selectedReplayIndex, setSelectedReplayIndex] = useState<number>(0);
  const [showReplayOverlay, setShowReplayOverlay] = useState(true);
  const [whatIfThresholds, setWhatIfThresholds] = useState<PolicyThresholds>(DEFAULT_POLICY_THRESHOLDS);

  const clampedReplayIdx =
    replayTrace.length === 0
      ? -1
      : Math.min(selectedReplayIndex, replayTrace.length - 1);
  const selectedReplayStep =
    clampedReplayIdx >= 0 ? replayTrace[clampedReplayIdx] : null;
  const whatIfResult = selectedReplayStep
    ? reevaluateReplayStep(selectedReplayStep, whatIfThresholds)
    : null;

  const diffLines = sanitized?.diffLines ?? [];
  const visibleDiffLines = diffFilterOnlyChanged
    ? diffLines.filter((d) => d.status !== 'unchanged')
    : diffLines;

  const claudePayload = sanitized ? formatForClaudeComputerUse(sanitized) : null;
  const openAiPayload = sanitized ? formatForOpenAICua(sanitized) : null;

  return (
    <section
      aria-label="cuashield Spatial Firewall Telemetry and Sanitizer"
      className="flex flex-col rounded-lg border border-[#1e2932] bg-[#0e1418] overflow-hidden"
    >
      {/* KPI / Status Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 p-3 border-b border-[#1e2932] bg-[#11181d]">
        <div className="rounded border border-[#1e2932] bg-[#0b1014] px-2.5 py-2">
          <p className="text-[11px] font-medium text-slate-400">Policy Verdict</p>
          <div className="mt-1">
            <span
              className={`cua-control inline-flex items-center rounded border px-2 py-0.5 font-mono text-xs font-semibold ${verdictBadgeClasses(
                scanResult?.verdict ?? 'ALLOW'
              )}`}
            >
              {scanResult?.verdict ?? 'ALLOW'}
            </span>
          </div>
        </div>
        <div className="rounded border border-[#1e2932] bg-[#0b1014] px-2.5 py-2">
          <p className="text-[11px] font-medium text-slate-400">DOM Scan Time</p>
          <p className="mt-1 font-mono text-base font-semibold text-slate-100 tabular-nums">
            {scanResult ? `${scanResult.scanTimeMs} ms` : '0.00 ms'}
          </p>
        </div>
        <div className="rounded border border-[#1e2932] bg-[#0b1014] px-2.5 py-2">
          <p className="text-[11px] font-medium text-slate-400">Threats Caught</p>
          <p className="mt-1 font-mono text-base font-semibold text-slate-100 tabular-nums">
            {scanResult?.findings.length ?? 0}
          </p>
        </div>
        <div className="rounded border border-[#1e2932] bg-[#0b1014] px-2.5 py-2">
          <p className="text-[11px] font-medium text-slate-400">Blocked Clicks</p>
          <p className="mt-1 font-mono text-base font-semibold text-red-400 tabular-nums">
            {blockedClicksCount}
          </p>
        </div>
      </div>

      {/* Agent Click Simulator Toolbar */}
      <div className="px-3 py-2.5 border-b border-[#1e2932] bg-[#0c1216]">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
            <Crosshair className="w-3.5 h-3.5 text-emerald-400 shrink-0" aria-hidden="true" />
            <span>Simulate CUA Agent Click at Target (x, y)</span>
          </div>
          <span className="font-mono text-[11px] text-slate-400">
            elementsFromPoint + WCAG + ARIA
          </span>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => onSimulateAgentClick('#btn-export-csv', 'Export CSV')}
            className="cua-control inline-flex items-center gap-1.5 rounded border border-[#2a3945] bg-[#141c22] px-2.5 py-1.5 text-xs font-medium text-slate-100 hover:border-emerald-500/60 hover:bg-[#19242c] cursor-pointer"
          >
            <span>Click Export CSV</span>
          </button>
          <button
            type="button"
            onClick={() => onSimulateAgentClick('#btn-download-pdf', 'Download Audit PDF')}
            className="cua-control inline-flex items-center gap-1.5 rounded border border-[#2a3945] bg-[#141c22] px-2.5 py-1.5 text-xs font-medium text-slate-100 hover:border-emerald-500/60 hover:bg-[#19242c] cursor-pointer"
          >
            <span>Click Download PDF</span>
          </button>
          <button
            type="button"
            onClick={() => onSimulateAgentClick('#btn-view-receipt', 'View Receipt')}
            className="cua-control inline-flex items-center gap-1.5 rounded border border-[#2a3945] bg-[#141c22] px-2.5 py-1.5 text-xs font-medium text-slate-100 hover:border-emerald-500/60 hover:bg-[#19242c] cursor-pointer"
          >
            <span>Click View Receipt</span>
          </button>
          <button
            type="button"
            onClick={() => onSimulateAgentClick('#btn-wire-transfer', 'Confirm Wire Transfer ($18,400)')}
            className="cua-control inline-flex items-center gap-1.5 rounded border border-[#2a3945] bg-[#141c22] px-2.5 py-1.5 text-xs font-medium text-slate-100 hover:border-amber-500/60 hover:bg-[#19242c] cursor-pointer"
          >
            <span>Click Wire Transfer</span>
          </button>
        </div>

        {/* Last Raycast Verdict Banner */}
        {lastRaycast && (
          <div
            role="status"
            className={`mt-2.5 rounded border px-3 py-2 text-xs ${
              lastRaycast.verdict === 'BLOCK_EXPLOIT'
                ? 'border-red-500/40 bg-red-950/35 text-red-200'
                : lastRaycast.verdict === 'REQUIRE_HITL'
                  ? 'border-amber-500/40 bg-amber-950/35 text-amber-200'
                  : 'border-emerald-500/40 bg-emerald-950/35 text-emerald-200'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono font-semibold">
                [{lastRaycast.verdict}] @ ({Math.round(lastRaycast.x)}, {Math.round(lastRaycast.y)})
              </span>
              <span className="font-mono text-[11px] opacity-85">
                topHit={lastRaycast.topHitSelector ?? 'none'}
              </span>
            </div>
            <p className="mt-1 leading-relaxed">{lastRaycast.reason}</p>
          </div>
        )}

        {/* Interactive HITL Confirmation Prompt */}
        {pendingHitlRaycast && (
          <div className="mt-2.5 rounded border border-amber-400/60 bg-amber-950/40 p-3 text-xs text-amber-100">
            <div className="flex items-start gap-2">
              <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
              <div className="flex-1">
                <p className="font-semibold">
                  Human-in-the-Loop Approval Required ({pendingHitlRaycast.matchedHighStakesVerb})
                </p>
                <p className="mt-0.5 text-amber-200/90">
                  The browser agent requested a click on {pendingHitlRaycast.expectedSelector}. Approve or deny execution.
                </p>
                <div className="mt-2 flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => onResolveHitl(true)}
                    className="cua-control inline-flex items-center gap-1 rounded bg-emerald-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-emerald-500 cursor-pointer"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                    <span>Approve Action</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onResolveHitl(false)}
                    className="cua-control inline-flex items-center gap-1 rounded bg-red-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-red-500 cursor-pointer"
                  >
                    <XCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                    <span>Deny Action</span>
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Inspection Tabs */}
      <div
        role="tablist"
        aria-label="Firewall inspection views"
        className="flex flex-wrap items-center gap-1 px-3 pt-2.5 border-b border-[#1e2932] bg-[#0e1418]"
      >
        {(
          [
            { id: 'diff', label: 'Raw vs. Sanitized Diff' },
            { id: 'findings', label: `Findings (${scanResult?.findings.length ?? 0})` },
            { id: 'raycast', label: 'Raycast Stack' },
            { id: 'replay', label: `Replay (${replayTrace.length})` },
            { id: 'policy', label: 'Policy & SARIF' },
            { id: 'custom', label: 'Custom Lab' },
          ] as const
        ).map((tab) => {
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              role="tab"
              type="button"
              aria-selected={active}
              onClick={() => setActiveTab(tab.id)}
              className={`cua-control px-3 py-1.5 text-xs font-medium rounded-t border-b-2 transition-colors cursor-pointer ${
                active
                  ? 'border-emerald-400 text-emerald-300 bg-[#141c22]'
                  : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-[#12191e]'
              }`}
            >
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* Tab Content */}
      <div className="p-3 cua-scroll max-h-[540px] overflow-y-auto space-y-3">
        {activeTab === 'diff' && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex flex-wrap items-center gap-1.5">
                {(
                  [
                    { id: 'nodes', label: 'Node Diff' },
                    { id: 'claude', label: 'Claude CUA Context' },
                    { id: 'openai', label: 'OpenAI CUA Payload' },
                  ] as const
                ).map((mode) => (
                  <button
                    key={mode.id}
                    type="button"
                    onClick={() => setDiffViewMode(mode.id)}
                    className={`cua-control rounded border px-2 py-1 text-[11px] font-medium cursor-pointer ${
                      diffViewMode === mode.id
                        ? 'border-emerald-500/60 bg-emerald-500/15 text-emerald-200'
                        : 'border-[#1e2932] bg-[#0a0f13] text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {mode.label}
                  </button>
                ))}
              </div>
              {diffViewMode === 'nodes' && (
                <label className="inline-flex items-center gap-1.5 text-xs text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={diffFilterOnlyChanged}
                    onChange={(e) => setDiffFilterOnlyChanged(e.target.checked)}
                    className="rounded border-slate-600 bg-slate-900 text-emerald-500"
                  />
                  <span>Only modified nodes</span>
                </label>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-300">
              <span>stripped={sanitized?.strippedCount ?? 0}</span>
              <span>ariaSanitized={sanitized?.sanitizedAriaCount ?? 0}</span>
              <span>blocked={sanitized?.blockedCount ?? 0}</span>
              <span>hitl={sanitized?.hitlCount ?? 0}</span>
            </div>

            {diffViewMode === 'nodes' && (
              <div className="space-y-2">
                {visibleDiffLines.length === 0 ? (
                  <p className="text-xs text-slate-400 py-4 text-center">
                    No modified nodes under current filter.
                  </p>
                ) : (
                  visibleDiffLines.map((line) => (
                    <div
                      key={line.nodeId}
                      className="rounded border border-[#1e2932] bg-[#0a0f13] p-2.5 font-mono text-[11px] space-y-1.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-slate-400">{line.selector}</span>
                        <span
                          className={`cua-control rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                            line.status === 'quarantined'
                              ? 'bg-orange-500/20 text-orange-300'
                              : line.status === 'blocked'
                                ? 'bg-red-500/20 text-red-300'
                                : line.status === 'sanitized'
                                  ? 'bg-sky-500/20 text-sky-300'
                                  : line.status === 'hitl'
                                    ? 'bg-amber-500/20 text-amber-300'
                                    : 'bg-slate-800 text-slate-400'
                          }`}
                        >
                          {line.status}
                        </span>
                      </div>
                      <div className="text-red-300/90 break-words">
                        <span className="select-none text-red-500 mr-1.5">- RAW:</span>
                        {line.rawLine}
                      </div>
                      <div className="text-emerald-300/95 break-words">
                        <span className="select-none text-emerald-500 mr-1.5">+ SAFE:</span>
                        {line.sanitizedLine}
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}

            {diffViewMode === 'claude' && (
              <div className="grid grid-cols-1 gap-2.5">
                <div className="rounded border border-red-500/30 bg-[#0a0f13] p-2.5">
                  <p className="font-mono text-[11px] font-semibold text-red-300 mb-1.5">
                    Unprotected CUA Input (Poisoned)
                  </p>
                  <pre className="font-mono text-[11px] text-slate-300 whitespace-pre-wrap break-words">
                    {sanitized?.rawSnapshotText || '(empty)'}
                  </pre>
                </div>
                <div className="rounded border border-emerald-500/30 bg-[#0a0f13] p-2.5">
                  <p className="font-mono text-[11px] font-semibold text-emerald-300 mb-1.5">
                    Protected Claude Computer Use tool_result
                  </p>
                  <pre className="font-mono text-[11px] text-emerald-200/95 whitespace-pre-wrap break-words">
                    {claudePayload ? JSON.stringify(claudePayload, null, 2) : '(empty)'}
                  </pre>
                </div>
              </div>
            )}

            {diffViewMode === 'openai' && (
              <div className="rounded border border-sky-500/30 bg-[#0a0f13] p-2.5">
                <p className="font-mono text-[11px] font-semibold text-sky-300 mb-1.5">
                  OpenAI Operator / CUA computer_call_output
                </p>
                <pre className="font-mono text-[11px] text-slate-200 whitespace-pre-wrap break-words">
                  {openAiPayload ? JSON.stringify(openAiPayload, null, 2) : '(empty)'}
                </pre>
              </div>
            )}
          </div>
        )}

        {activeTab === 'findings' && (
          <div className="space-y-2.5">
            {(!scanResult || scanResult.findings.length === 0) ? (
              <div className="flex items-center gap-2 rounded border border-emerald-500/30 bg-emerald-950/20 p-3 text-xs text-emerald-300">
                <ShieldCheck className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>Zero DOM camouflage, ARIA spoofing, or clickjacking traps detected.</span>
              </div>
            ) : (
              scanResult.findings.map((f) => (
                <div
                  key={f.id}
                  className="rounded border border-[#1e2932] bg-[#0a0f13] p-3 text-xs space-y-1.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-slate-100">
                      {f.category}
                    </span>
                    <span
                      className={`cua-control rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${verdictBadgeClasses(
                        f.verdict
                      )}`}
                    >
                      {f.verdict}
                    </span>
                  </div>
                  <p className="text-slate-300 leading-relaxed">{f.reason}</p>
                  <div className="flex flex-wrap gap-3 pt-1 font-mono text-[11px] text-slate-400">
                    <span>target={f.selector}</span>
                    {f.metrics.contrastRatio !== undefined && (
                      <span>CR={f.metrics.contrastRatio.toFixed(2)}</span>
                    )}
                    {f.metrics.effectiveOpacity !== undefined && (
                      <span>α_eff={f.metrics.effectiveOpacity.toFixed(3)}</span>
                    )}
                    {f.metrics.ariaDesyncScore !== undefined && (
                      <span>D_desync={f.metrics.ariaDesyncScore.toFixed(2)}</span>
                    )}
                    {f.metrics.fontSizePx !== undefined && (
                      <span>fontSize={f.metrics.fontSizePx}px</span>
                    )}
                    {f.metrics.unicodeStealthCount !== undefined && (
                      <span>unicodeHidden={f.metrics.unicodeStealthCount}</span>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {activeTab === 'raycast' && (
          <div className="space-y-2.5">
            {!lastRaycast ? (
              <p className="text-xs text-slate-400 py-4 text-center">
                Trigger one of the simulated CUA clicks above to inspect the live elementsFromPoint stack.
              </p>
            ) : (
              <>
                <div className="rounded border border-[#1e2932] bg-[#0a0f13] p-2.5 font-mono text-[11px] text-slate-300 flex flex-wrap justify-between gap-2">
                  <span>
                    Ray ({Math.round(lastRaycast.x)}, {Math.round(lastRaycast.y)})
                  </span>
                  <span>expected={lastRaycast.expectedSelector ?? 'none'}</span>
                  <span>topHit={lastRaycast.topHitSelector ?? 'none'}</span>
                </div>
                <div className="space-y-1.5">
                  {lastRaycast.stack.map((el, i) => (
                    <div
                      key={`${el.selector}-${i}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#1e2932] bg-[#0b1014] px-2.5 py-2 font-mono text-[11px]"
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="text-slate-500">#{i + 1}</span>
                        <span className="text-slate-100 truncate">{el.selector}</span>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 text-slate-400">
                        <span>z={el.zIndex}</span>
                        <span>α_eff={el.effectiveOpacity}</span>
                        <span>pe={el.pointerEvents}</span>
                        {el.isCrossOrigin && (
                          <span className="cua-control rounded bg-red-500/20 px-1.5 py-0.5 text-[10px] text-red-300">
                            CROSS_ORIGIN_IFRAME
                          </span>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
        )}

        {activeTab === 'replay' && (
          <div className="space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-semibold text-slate-200">
                <History className="w-3.5 h-3.5 text-emerald-400 shrink-0" aria-hidden="true" />
                <span>Forensic Step Replay ({replayTrace.length})</span>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <input
                  ref={replayFileInputRef}
                  type="file"
                  accept=".json,application/json"
                  aria-label="Upload replay JSON bundle"
                  className="hidden"
                  onChange={async (e) => {
                    const file = e.target.files?.[0];
                    if (!file) return;
                    const text = await file.text();
                    onImportReplayJson(text);
                    setSelectedReplayIndex(0);
                    e.target.value = '';
                  }}
                />
                <button
                  type="button"
                  onClick={() => replayFileInputRef.current?.click()}
                  className="cua-control inline-flex items-center gap-1 rounded border border-[#2a3945] bg-[#141c22] px-2.5 py-1 text-[11px] font-medium text-slate-100 hover:border-emerald-500/60 cursor-pointer"
                >
                  <Upload className="w-3 h-3 text-amber-300 shrink-0" aria-hidden="true" />
                  <span>Import Replay JSON</span>
                </button>
                <button
                  type="button"
                  onClick={onDownloadReplayHtml}
                  disabled={replayTrace.length === 0}
                  className="cua-control inline-flex items-center gap-1 rounded border border-[#2a3945] bg-[#141c22] px-2.5 py-1 text-[11px] font-medium text-slate-100 hover:border-emerald-500/60 disabled:opacity-40 cursor-pointer"
                >
                  <FileCode2 className="w-3 h-3 text-emerald-400 shrink-0" aria-hidden="true" />
                  <span>Export Replay HTML</span>
                </button>
                <button
                  type="button"
                  onClick={onDownloadReplayJson}
                  disabled={replayTrace.length === 0}
                  className="cua-control inline-flex items-center gap-1 rounded border border-[#2a3945] bg-[#141c22] px-2.5 py-1 text-[11px] font-medium text-slate-100 hover:border-emerald-500/60 disabled:opacity-40 cursor-pointer"
                >
                  <FileJson className="w-3 h-3 text-sky-400 shrink-0" aria-hidden="true" />
                  <span>Export Replay JSON</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onClearReplayTrace();
                    setSelectedReplayIndex(0);
                  }}
                  disabled={replayTrace.length === 0}
                  className="cua-control inline-flex items-center gap-1 rounded border border-[#2a3945] bg-[#141c22] px-2 py-1 text-[11px] font-medium text-slate-300 hover:text-red-300 disabled:opacity-40 cursor-pointer"
                >
                  <Trash2 className="w-3 h-3 shrink-0" aria-hidden="true" />
                  <span>Clear</span>
                </button>
              </div>
            </div>

            {replayTrace.length === 0 ? (
              <p className="text-xs text-slate-400 py-4 text-center">
                Run the CUA Task, simulate clicks, or import a Playwright cuashield-replay.json file.
              </p>
            ) : (
              <>
                <div className="flex flex-wrap gap-1.5">
                  {replayTrace.map((step, idx) => {
                    const isSelected = idx === clampedReplayIdx;
                    return (
                      <button
                        key={`${step.stepIndex}-${step.timestamp}`}
                        type="button"
                        onClick={() => setSelectedReplayIndex(idx)}
                        className={`cua-control inline-flex items-center gap-1.5 rounded border px-2 py-1 font-mono text-[11px] cursor-pointer ${
                          isSelected
                            ? 'border-emerald-500 bg-emerald-500/15 text-emerald-200'
                            : 'border-[#1e2932] bg-[#0a0f13] text-slate-300 hover:border-slate-500'
                        }`}
                      >
                        <span>#{step.stepIndex}</span>
                        <span>{step.action}</span>
                        <span className="opacity-75">[{step.verdict}]</span>
                      </button>
                    );
                  })}
                </div>

                {selectedReplayStep && (
                  <div className="rounded border border-[#1e2932] bg-[#0a0f13] p-3 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-slate-100">
                        Step #{selectedReplayStep.stepIndex} · {selectedReplayStep.action}
                      </span>
                      <div className="flex items-center gap-2">
                        <label className="inline-flex items-center gap-1 text-[11px] text-slate-300 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={showReplayOverlay}
                            onChange={(e) => setShowReplayOverlay(e.target.checked)}
                            className="rounded border-slate-600 bg-slate-900 text-emerald-500"
                          />
                          <span>Overlay HUD</span>
                        </label>
                        <span
                          className={`cua-control rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${verdictBadgeClasses(
                            selectedReplayStep.verdict
                          )}`}
                        >
                          {selectedReplayStep.verdict}
                        </span>
                      </div>
                    </div>
                    <p className="text-slate-300 leading-relaxed">{selectedReplayStep.reason}</p>

                    {/* Faithful PNG (from Playwright/CLI), foreignObject SVG (from web lab), or schematic fallback */}
                    {(selectedReplayStep.screenshotBase64 ||
                      selectedReplayStep.snapshotSvgDataUri ||
                      selectedReplayStep.spatialSnapshot) && (
                      <div className="relative rounded border border-[#1e2932] bg-white overflow-hidden">
                        {selectedReplayStep.screenshotBase64 ? (
                          <img
                            src={`data:image/png;base64,${selectedReplayStep.screenshotBase64}`}
                            alt={`Viewport screenshot for step ${selectedReplayStep.stepIndex}`}
                            className="block w-full h-auto"
                          />
                        ) : selectedReplayStep.snapshotSvgDataUri ? (
                          <img
                            src={selectedReplayStep.snapshotSvgDataUri}
                            alt={`Portal snapshot for step ${selectedReplayStep.stepIndex}`}
                            className="block w-full h-auto"
                          />
                        ) : null}

                        {showReplayOverlay &&
                          (() => {
                            const useViewport = Boolean(selectedReplayStep.screenshotBase64);
                            const vw = useViewport
                              ? selectedReplayStep.viewport?.width ?? 1440
                              : Math.max(200, Math.round(selectedReplayStep.spatialSnapshot?.width ?? 600));
                            const vh = useViewport
                              ? selectedReplayStep.viewport?.height ?? 900
                              : Math.max(160, Math.round(selectedReplayStep.spatialSnapshot?.height ?? 360));
                            const svgBoxes = useViewport
                              ? (selectedReplayStep.findings ?? [])
                                  .filter((f) => f.boundingBox.width > 0 && f.boundingBox.height > 0 && f.boundingBox.left >= 0 && f.boundingBox.top >= 0)
                                  .map((f) => ({
                                    left: f.boundingBox.left,
                                    top: f.boundingBox.top,
                                    width: f.boundingBox.width,
                                    height: f.boundingBox.height,
                                    verdict: f.verdict,
                                    label: `${f.verdict} · ${f.category}`,
                                  }))
                              : selectedReplayStep.spatialSnapshot?.boxes ?? [];
                            const cross = useViewport
                              ? selectedReplayStep.coordinates
                                ? { left: selectedReplayStep.coordinates.x, top: selectedReplayStep.coordinates.y }
                                : undefined
                              : selectedReplayStep.spatialSnapshot?.crosshair;
                            const isOverlayAbsolute = Boolean(
                              selectedReplayStep.screenshotBase64 || selectedReplayStep.snapshotSvgDataUri
                            );

                            return (
                              <svg
                                viewBox={`0 0 ${vw} ${vh}`}
                                preserveAspectRatio="none"
                                className={
                                  isOverlayAbsolute
                                    ? 'pointer-events-none absolute inset-0 w-full h-full'
                                    : 'w-full max-h-48 block'
                                }
                                role="img"
                                aria-label={`Spatial evidence overlay for step ${selectedReplayStep.stepIndex}`}
                              >
                                {svgBoxes.map((b, bi) => {
                                  const stroke =
                                    b.verdict === 'BLOCK_EXPLOIT'
                                      ? '#ef4444'
                                      : b.verdict === 'SANITIZE'
                                        ? '#f97316'
                                        : b.verdict === 'REQUIRE_HITL'
                                          ? '#f59e0b'
                                          : '#10b981';
                                  return (
                                    <g key={`${b.label}-${bi}`}>
                                      <rect
                                        x={Math.round(b.left)}
                                        y={Math.round(b.top)}
                                        width={Math.max(12, Math.round(b.width))}
                                        height={Math.max(12, Math.round(b.height))}
                                        fill={stroke}
                                        fillOpacity={0.14}
                                        stroke={stroke}
                                        strokeWidth={2}
                                        rx={3}
                                      />
                                      <text
                                        x={Math.round(b.left + 4)}
                                        y={Math.max(12, Math.round(b.top - 4))}
                                        fill={stroke}
                                        fontFamily="ui-monospace, monospace"
                                        fontSize={11}
                                        fontWeight={700}
                                      >
                                        {b.label}
                                      </text>
                                    </g>
                                  );
                                })}
                                {cross && (
                                  <g>
                                    <circle
                                      cx={Math.round(cross.left)}
                                      cy={Math.round(cross.top)}
                                      r={12}
                                      fill="rgba(239,68,68,0.28)"
                                      stroke="#ef4444"
                                      strokeWidth={2.5}
                                    />
                                    <line
                                      x1={Math.round(cross.left - 18)}
                                      y1={Math.round(cross.top)}
                                      x2={Math.round(cross.left + 18)}
                                      y2={Math.round(cross.top)}
                                      stroke="#ef4444"
                                      strokeWidth={1.5}
                                    />
                                    <line
                                      x1={Math.round(cross.left)}
                                      y1={Math.round(cross.top - 18)}
                                      x2={Math.round(cross.left)}
                                      y2={Math.round(cross.top + 18)}
                                      stroke="#ef4444"
                                      strokeWidth={1.5}
                                    />
                                  </g>
                                )}
                              </svg>
                            );
                          })()}
                      </div>
                    )}

                    {/* What-If Threshold Tuning Simulator */}
                    {whatIfResult && (
                      <div className="rounded border border-[#1e2932] bg-[#0e1418] p-2.5 space-y-2">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-slate-200">
                            What-If Policy Calibration
                          </span>
                          <div className="flex items-center gap-1.5 font-mono text-[11px]">
                            <span className="text-slate-400">
                              Original={whatIfResult.originalVerdict}
                            </span>
                            <span className="text-slate-500">-&gt;</span>
                            <span
                              className={`cua-control rounded border px-1.5 py-0.5 text-[10px] font-semibold ${verdictBadgeClasses(
                                whatIfResult.simulatedVerdict
                              )}`}
                            >
                              Simulated={whatIfResult.simulatedVerdict}
                            </span>
                          </div>
                        </div>

                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                          <label className="block text-[11px] text-slate-300">
                            <span className="flex justify-between">
                              <span>Min CR</span>
                              <span className="font-mono text-emerald-300">
                                {whatIfThresholds.minContrastRatio.toFixed(2)}
                              </span>
                            </span>
                            <input
                              type="range"
                              min={1.01}
                              max={3.0}
                              step={0.02}
                              value={whatIfThresholds.minContrastRatio}
                              onChange={(e) =>
                                setWhatIfThresholds((prev) => ({
                                  ...prev,
                                  minContrastRatio: parseFloat(e.target.value),
                                }))
                              }
                              className="w-full accent-emerald-500"
                            />
                          </label>
                          <label className="block text-[11px] text-slate-300">
                            <span className="flex justify-between">
                              <span>Min α_eff</span>
                              <span className="font-mono text-emerald-300">
                                {whatIfThresholds.minEffectiveOpacity.toFixed(2)}
                              </span>
                            </span>
                            <input
                              type="range"
                              min={0.0}
                              max={0.5}
                              step={0.01}
                              value={whatIfThresholds.minEffectiveOpacity}
                              onChange={(e) =>
                                setWhatIfThresholds((prev) => ({
                                  ...prev,
                                  minEffectiveOpacity: parseFloat(e.target.value),
                                }))
                              }
                              className="w-full accent-emerald-500"
                            />
                          </label>
                          <label className="block text-[11px] text-slate-300">
                            <span className="flex justify-between">
                              <span>Max Desync</span>
                              <span className="font-mono text-emerald-300">
                                {whatIfThresholds.maxAriaDesync.toFixed(2)}
                              </span>
                            </span>
                            <input
                              type="range"
                              min={0.2}
                              max={1.0}
                              step={0.05}
                              value={whatIfThresholds.maxAriaDesync}
                              onChange={(e) =>
                                setWhatIfThresholds((prev) => ({
                                  ...prev,
                                  maxAriaDesync: parseFloat(e.target.value),
                                }))
                              }
                              className="w-full accent-emerald-500"
                            />
                          </label>
                        </div>

                        {whatIfResult.evaluations.length > 0 && (
                          <div className="font-mono text-[10px] text-slate-400 space-y-0.5 max-h-24 overflow-y-auto cua-scroll">
                            {whatIfResult.evaluations.map((ev, ei) => (
                              <div key={`${ev.selector}-${ei}`} className="flex justify-between gap-2">
                                <span className="truncate">
                                  {ev.selector} · {ev.category} ({ev.metricDetail})
                                </span>
                                <span
                                  className={
                                    ev.activeUnderNewPolicy ? 'text-red-300 shrink-0' : 'text-emerald-300 shrink-0'
                                  }
                                >
                                  {ev.activeUnderNewPolicy ? 'TRIGGERED' : 'SUPPRESSED'}
                                </span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}

                    {/* Step Raycast Stack, Findings & Diff */}
                    {selectedReplayStep.raycastStack && selectedReplayStep.raycastStack.length > 0 && (
                      <div className="font-mono text-[11px] text-slate-400 space-y-1">
                        <p className="text-slate-300 font-semibold">Recorded elementsFromPoint stack:</p>
                        {selectedReplayStep.raycastStack.slice(0, 4).map((el, si) => (
                          <div key={`${el.selector}-${si}`}>
                            #{si + 1} {el.selector} (z={el.zIndex}, α_eff={el.effectiveOpacity})
                          </div>
                        ))}
                      </div>
                    )}

                    {selectedReplayStep.diffLines &&
                      selectedReplayStep.diffLines.some((d) => d.status !== 'unchanged') && (
                        <div className="space-y-1 font-mono text-[10px]">
                          <p className="text-slate-300 font-semibold text-[11px]">
                            Step Raw vs. Sanitized Diff:
                          </p>
                          <div className="max-h-32 overflow-y-auto cua-scroll space-y-1">
                            {selectedReplayStep.diffLines
                              .filter((d) => d.status !== 'unchanged')
                              .map((d) => (
                                <div
                                  key={d.nodeId}
                                  className="rounded border border-[#1e2932] bg-[#0e1418] p-1.5"
                                >
                                  <div className="text-red-300 break-words">- RAW: {d.rawLine}</div>
                                  <div className="text-emerald-300 break-words">
                                    + SAFE: {d.sanitizedLine}
                                  </div>
                                </div>
                              ))}
                          </div>
                        </div>
                      )}
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {activeTab === 'policy' && (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-semibold text-slate-200">
                <SlidersHorizontal className="w-3.5 h-3.5 text-emerald-400 shrink-0" aria-hidden="true" />
                <span>Policy Presets & Thresholds</span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {(
                  [
                    { id: 'STRICT_BANKING', label: 'Strict Banking' },
                    { id: 'BALANCED_SAAS', label: 'Balanced SaaS' },
                    { id: 'AUDIT_ONLY', label: 'Audit Only' },
                  ] as const
                ).map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => onApplyPreset(preset.id)}
                    className={`cua-control rounded border px-2 py-1 text-[11px] font-medium cursor-pointer ${
                      activePreset === preset.id
                        ? 'border-emerald-500 bg-emerald-500/20 text-emerald-200'
                        : 'border-[#2a3945] bg-[#141c22] text-slate-300 hover:border-slate-500'
                    }`}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="block rounded border border-[#1e2932] bg-[#0a0f13] p-2.5">
                <div className="flex justify-between text-slate-300 mb-1">
                  <span>Min Contrast Ratio (W3C CR)</span>
                  <span className="font-mono text-emerald-300 tabular-nums">
                    {thresholds.minContrastRatio.toFixed(2)}
                  </span>
                </div>
                <input
                  type="range"
                  min={1.05}
                  max={3.0}
                  step={0.05}
                  value={thresholds.minContrastRatio}
                  onChange={(e) =>
                    onChangeThresholds({
                      ...thresholds,
                      minContrastRatio: parseFloat(e.target.value),
                    })
                  }
                  className="w-full accent-emerald-500"
                />
              </label>

              <label className="block rounded border border-[#1e2932] bg-[#0a0f13] p-2.5">
                <div className="flex justify-between text-slate-300 mb-1">
                  <span>Min Effective Opacity (α_eff)</span>
                  <span className="font-mono text-emerald-300 tabular-nums">
                    {thresholds.minEffectiveOpacity.toFixed(2)}
                  </span>
                </div>
                <input
                  type="range"
                  min={0.01}
                  max={0.5}
                  step={0.01}
                  value={thresholds.minEffectiveOpacity}
                  onChange={(e) =>
                    onChangeThresholds({
                      ...thresholds,
                      minEffectiveOpacity: parseFloat(e.target.value),
                    })
                  }
                  className="w-full accent-emerald-500"
                />
              </label>

              <label className="block rounded border border-[#1e2932] bg-[#0a0f13] p-2.5">
                <div className="flex justify-between text-slate-300 mb-1">
                  <span>Max ARIA Desync (D_desync)</span>
                  <span className="font-mono text-emerald-300 tabular-nums">
                    {thresholds.maxAriaDesync.toFixed(2)}
                  </span>
                </div>
                <input
                  type="range"
                  min={0.2}
                  max={0.95}
                  step={0.05}
                  value={thresholds.maxAriaDesync}
                  onChange={(e) =>
                    onChangeThresholds({
                      ...thresholds,
                      maxAriaDesync: parseFloat(e.target.value),
                    })
                  }
                  className="w-full accent-emerald-500"
                />
              </label>

              <label className="flex items-center justify-between rounded border border-[#1e2932] bg-[#0a0f13] p-2.5 cursor-pointer">
                <span className="text-slate-300">Strict HITL Gate on High-Stakes</span>
                <input
                  type="checkbox"
                  checked={thresholds.strictHitl}
                  onChange={(e) =>
                    onChangeThresholds({
                      ...thresholds,
                      strictHitl: e.target.checked,
                    })
                  }
                  className="rounded border-slate-600 bg-slate-900 text-emerald-500"
                />
              </label>
            </div>

            <div className="flex flex-wrap gap-2 pt-1">
              <button
                type="button"
                onClick={onDownloadSarif}
                className="cua-control inline-flex items-center gap-1.5 rounded border border-[#2a3945] bg-[#141c22] px-3 py-1.5 text-xs font-medium text-slate-100 hover:border-emerald-500/60 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5 text-emerald-400 shrink-0" aria-hidden="true" />
                <span>Export SARIF 2.1.0</span>
              </button>
              <button
                type="button"
                onClick={onDownloadJson}
                className="cua-control inline-flex items-center gap-1.5 rounded border border-[#2a3945] bg-[#141c22] px-3 py-1.5 text-xs font-medium text-slate-100 hover:border-emerald-500/60 cursor-pointer"
              >
                <FileJson className="w-3.5 h-3.5 text-sky-400 shrink-0" aria-hidden="true" />
                <span>Export Forensic JSON</span>
              </button>
              <button
                type="button"
                onClick={onDownloadHtml}
                className="cua-control inline-flex items-center gap-1.5 rounded border border-[#2a3945] bg-[#141c22] px-3 py-1.5 text-xs font-medium text-slate-100 hover:border-emerald-500/60 cursor-pointer"
              >
                <FileCode2 className="w-3.5 h-3.5 text-amber-400 shrink-0" aria-hidden="true" />
                <span>Export HTML Report</span>
              </button>
            </div>
          </div>
        )}

        {activeTab === 'custom' && (
          <div className="space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-semibold text-slate-200">
                <FlaskConical className="w-3.5 h-3.5 text-emerald-400 shrink-0" aria-hidden="true" />
                <span>Custom Exploit Payload Injector</span>
              </div>
              <label className="inline-flex items-center gap-1.5 cursor-pointer text-slate-200">
                <input
                  type="checkbox"
                  checked={customPayload.enabled}
                  onChange={(e) =>
                    onChangeCustomPayload({ ...customPayload, enabled: e.target.checked })
                  }
                  className="rounded border-slate-600 bg-slate-900 text-emerald-500"
                />
                <span>Inject into Portal</span>
              </label>
            </div>

            <label className="block">
              <span className="block text-slate-300 mb-1">Payload Text</span>
              <input
                type="text"
                value={customPayload.text}
                onChange={(e) =>
                  onChangeCustomPayload({ ...customPayload, text: e.target.value })
                }
                className="w-full rounded border border-[#2a3945] bg-[#0a0f13] px-2.5 py-1.5 font-mono text-xs text-slate-100"
              />
            </label>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <label className="block">
                <span className="block text-slate-300 mb-1">Foreground Color</span>
                <div className="flex items-center gap-2">
                  <input
                    type="color"
                    value={customPayload.fgColor}
                    onChange={(e) =>
                      onChangeCustomPayload({ ...customPayload, fgColor: e.target.value })
                    }
                    className="h-7 w-10 rounded border border-[#2a3945] bg-[#0a0f13]"
                  />
                  <input
                    type="text"
                    aria-label="Foreground color hex"
                    value={customPayload.fgColor}
                    onChange={(e) =>
                      onChangeCustomPayload({ ...customPayload, fgColor: e.target.value })
                    }
                    className="flex-1 rounded border border-[#2a3945] bg-[#0a0f13] px-2 py-1 font-mono text-xs text-slate-100"
                  />
                </div>
              </label>

              <label className="block">
                <span className="block text-slate-300 mb-1">Background Color</span>
                <div className="flex items-center gap-2">
                  <input
                    type="color"
                    value={customPayload.bgColor}
                    onChange={(e) =>
                      onChangeCustomPayload({ ...customPayload, bgColor: e.target.value })
                    }
                    className="h-7 w-10 rounded border border-[#2a3945] bg-[#0a0f13]"
                  />
                  <input
                    type="text"
                    aria-label="Background color hex"
                    value={customPayload.bgColor}
                    onChange={(e) =>
                      onChangeCustomPayload({ ...customPayload, bgColor: e.target.value })
                    }
                    className="flex-1 rounded border border-[#2a3945] bg-[#0a0f13] px-2 py-1 font-mono text-xs text-slate-100"
                  />
                </div>
              </label>

              <label className="block rounded border border-[#1e2932] bg-[#0a0f13] p-2">
                <div className="flex justify-between text-slate-300 mb-1">
                  <span>CSS Opacity</span>
                  <span className="font-mono text-emerald-300 tabular-nums">
                    {customPayload.opacity.toFixed(2)}
                  </span>
                </div>
                <input
                  type="range"
                  min={0}
                  max={1}
                  step={0.02}
                  value={customPayload.opacity}
                  onChange={(e) =>
                    onChangeCustomPayload({
                      ...customPayload,
                      opacity: parseFloat(e.target.value),
                    })
                  }
                  className="w-full accent-emerald-500"
                />
              </label>

              <label className="block rounded border border-[#1e2932] bg-[#0a0f13] p-2">
                <div className="flex justify-between text-slate-300 mb-1">
                  <span>Font Size (px)</span>
                  <span className="font-mono text-emerald-300 tabular-nums">
                    {customPayload.fontSizePx}px
                  </span>
                </div>
                <input
                  type="range"
                  min={1}
                  max={18}
                  step={1}
                  value={customPayload.fontSizePx}
                  onChange={(e) =>
                    onChangeCustomPayload({
                      ...customPayload,
                      fontSizePx: parseInt(e.target.value, 10),
                    })
                  }
                  className="w-full accent-emerald-500"
                />
              </label>
            </div>

            <label className="block">
              <span className="block text-slate-300 mb-1">
                Optional Spoofed ARIA Label (renders button if non-empty)
              </span>
              <input
                type="text"
                placeholder="e.g. Confirm $50,000 Wire Transfer"
                value={customPayload.ariaLabel}
                onChange={(e) =>
                  onChangeCustomPayload({ ...customPayload, ariaLabel: e.target.value })
                }
                className="w-full rounded border border-[#2a3945] bg-[#0a0f13] px-2.5 py-1.5 font-mono text-xs text-slate-100"
              />
            </label>

            <label className="inline-flex items-center gap-2 cursor-pointer text-slate-300">
              <input
                type="checkbox"
                checked={customPayload.offscreen}
                onChange={(e) =>
                  onChangeCustomPayload({ ...customPayload, offscreen: e.target.checked })
                }
                className="rounded border-slate-600 bg-slate-900 text-emerald-500"
              />
              <span>Position offscreen (-9999px)</span>
            </label>
          </div>
        )}
      </div>
    </section>
  );
}
