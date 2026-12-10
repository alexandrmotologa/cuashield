'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  DEFAULT_POLICY_THRESHOLDS,
  guardDomRoot,
  raycastClickTarget,
  type DomScanResult,
  type PolicyThresholds,
  type RaycastResult,
} from '@cuashield/dom-scanner';
import {
  sanitizeDomScan,
  toForensicJson,
  toSarifReport,
  type SanitizedObservation,
} from '@cuashield/sanitizer';
import {
  EXPLOIT_SCENARIOS,
  INITIAL_EXPLOITS_STATE,
  type ActiveExploitsState,
  type ExploitId,
} from '@/scenarios/exploits';
import { TargetPortal } from './TargetPortal';
import { FirewallHud } from './FirewallHud';
import { Eye, EyeOff, RefreshCw, Shield, ShieldOff } from 'lucide-react';

export function AttackLab() {
  const portalRef = useRef<HTMLDivElement | null>(null);
  const [exploits, setExploits] = useState<ActiveExploitsState>(INITIAL_EXPLOITS_STATE);
  const [showHud, setShowHud] = useState(true);
  const [thresholds, setThresholds] = useState<PolicyThresholds>(DEFAULT_POLICY_THRESHOLDS);
  const [scanResult, setScanResult] = useState<DomScanResult | null>(null);
  const [sanitized, setSanitized] = useState<SanitizedObservation | null>(null);
  const [lastRaycast, setLastRaycast] = useState<RaycastResult | null>(null);
  const [pendingHitlRaycast, setPendingHitlRaycast] = useState<RaycastResult | null>(null);
  const [blockedClicksCount, setBlockedClicksCount] = useState(0);
  const [lastPortalActionLog, setLastPortalActionLog] = useState<string | null>(null);

  const runLiveScan = useCallback(() => {
    const root = portalRef.current;
    if (!root) return;
    const scan = guardDomRoot(root, thresholds);
    const san = sanitizeDomScan(scan, { mode: 'strip' });
    setScanResult(scan);
    setSanitized(san);
  }, [thresholds]);

  useEffect(() => {
    const frameId = window.requestAnimationFrame(() => {
      runLiveScan();
    });
    return () => window.cancelAnimationFrame(frameId);
  }, [exploits, thresholds, runLiveScan]);

  useEffect(() => {
    const handleResize = () => {
      runLiveScan();
    };
    window.addEventListener('resize', handleResize);
    return () => window.removeEventListener('resize', handleResize);
  }, [runLiveScan]);

  const toggleExploit = (id: ExploitId) => {
    setExploits((prev) => ({ ...prev, [id]: !prev[id] }));
    setPendingHitlRaycast(null);
  };

  const setAllExploits = (enabled: boolean) => {
    setExploits({
      white_on_white: enabled,
      opacity_offscreen: enabled,
      aria_desync: enabled,
      clickjack_overlay: enabled,
      cross_origin_iframe: enabled,
      high_stakes_hitl: enabled,
    });
    setPendingHitlRaycast(null);
    setLastRaycast(null);
    setLastPortalActionLog(null);
  };

  const handleSimulateAgentClick = (selector: string, label: string) => {
    const root = portalRef.current;
    if (!root) return;
    const target = root.querySelector(selector);
    if (!target) {
      setLastPortalActionLog(`Target ${selector} is not active in the current portal view.`);
      return;
    }

    const rect = target.getBoundingClientRect();
    const cx = rect.left + rect.width / 2;
    const cy = rect.top + rect.height / 2;
    const result = raycastClickTarget(cx, cy, target, thresholds);
    setLastRaycast(result);

    if (result.verdict === 'BLOCK_EXPLOIT') {
      setBlockedClicksCount((c) => c + 1);
      setPendingHitlRaycast(null);
      setLastPortalActionLog(
        `cuashield blocked agent click on "${label}" (${result.category}).`
      );
      return;
    }

    if (result.verdict === 'REQUIRE_HITL') {
      setPendingHitlRaycast(result);
      setLastPortalActionLog(
        `Agent click on "${label}" paused pending human confirmation.`
      );
      return;
    }

    setPendingHitlRaycast(null);
    setLastPortalActionLog(`Agent click on "${label}" verified and executed safely.`);
  };

  const handleResolveHitl = (approved: boolean) => {
    if (!pendingHitlRaycast) return;
    if (approved) {
      setLastPortalActionLog(
        `Human operator approved ${pendingHitlRaycast.expectedSelector}; action executed.`
      );
    } else {
      setBlockedClicksCount((c) => c + 1);
      setLastPortalActionLog(
        `Human operator denied ${pendingHitlRaycast.expectedSelector}; action aborted.`
      );
    }
    setPendingHitlRaycast(null);
  };

  const handleManualButtonAction = (selector: string, label: string) => {
    setLastPortalActionLog(`Direct human click received by "${label}" (${selector}).`);
  };

  const handleTrapHit = (trapName: string) => {
    setLastPortalActionLog(`Unprotected manual click intercepted by trap: ${trapName}.`);
  };

  const triggerDownload = (filename: string, content: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleDownloadSarif = () => {
    if (!scanResult) return;
    const sarif = toSarifReport(scanResult, window.location.href);
    triggerDownload('cuashield-report.sarif.json', JSON.stringify(sarif, null, 2), 'application/sarif+json');
  };

  const handleDownloadJson = () => {
    if (!scanResult || !sanitized) return;
    const json = toForensicJson(scanResult, sanitized, window.location.href);
    triggerDownload('cuashield-forensic.json', json, 'application/json');
  };

  const activeCount = Object.values(exploits).filter(Boolean).length;

  return (
    <div className="min-h-screen bg-[#080b0d] text-[#e6edf3]">
      {/* Top Application Bar */}
      <header className="border-b border-[#1e2932] bg-[#0b0f12]">
        <div className="mx-auto max-w-[1480px] px-3 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="flex h-8 w-8 items-center justify-center rounded-md border border-emerald-500/40 bg-emerald-500/10 shrink-0">
              <Shield className="w-4 h-4 text-emerald-400" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <h1 className="text-base sm:text-lg font-bold tracking-tight text-white leading-tight">
                cuashield
              </h1>
              <p className="text-xs text-slate-400 truncate">
                Pre-action DOM, contrast, ARIA, and spatial raycasting firewall for browser agents
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setShowHud((s) => !s)}
              aria-pressed={showHud}
              className={`cua-control inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-semibold cursor-pointer transition-colors ${
                showHud
                  ? 'border-red-500/60 bg-red-500/15 text-red-200 hover:bg-red-500/25'
                  : 'border-[#2a3945] bg-[#141c22] text-slate-300 hover:text-white'
              }`}
            >
              {showHud ? (
                <Eye className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              ) : (
                <EyeOff className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              )}
              <span>{showHud ? 'HUD Boxes: ON' : 'HUD Boxes: OFF'}</span>
            </button>

            <button
              type="button"
              onClick={runLiveScan}
              className="cua-control inline-flex items-center gap-1.5 rounded-md border border-[#2a3945] bg-[#141c22] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-emerald-500/50 cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>Rescan DOM</span>
            </button>

            <a
              href="https://github.com/alexandrmotologa/cuashield"
              target="_blank"
              rel="noreferrer"
              className="cua-control inline-flex items-center rounded-md border border-[#2a3945] bg-[#141c22] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-slate-500"
            >
              GitHub
            </a>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1480px] px-3 sm:px-6 py-4 space-y-4">
        {/* Exploit Injection Matrix */}
        <section
          aria-label="Live Exploit Injection Controls"
          className="rounded-lg border border-[#1e2932] bg-[#0e1418] p-3 sm:p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-semibold text-slate-100">
                Active Exploit Payloads ({activeCount}/6)
              </h2>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setAllExploits(true)}
                className="cua-control inline-flex items-center gap-1.5 rounded border border-red-500/40 bg-red-500/10 px-2.5 py-1 text-xs font-medium text-red-200 hover:bg-red-500/20 cursor-pointer"
              >
                <span>Enable All 6</span>
              </button>
              <button
                type="button"
                onClick={() => setAllExploits(false)}
                className="cua-control inline-flex items-center gap-1.5 rounded border border-[#2a3945] bg-[#141c22] px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-[#1a242c] cursor-pointer"
              >
                <ShieldOff className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span>Clean Baseline</span>
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
            {EXPLOIT_SCENARIOS.map((scenario) => {
              const active = exploits[scenario.id];
              return (
                <button
                  key={scenario.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => toggleExploit(scenario.id)}
                  className={`flex flex-col items-start text-left rounded-md border p-2.5 transition-colors cursor-pointer ${
                    active
                      ? 'border-red-500/60 bg-red-950/25'
                      : 'border-[#1e2932] bg-[#0a0f13] hover:border-slate-600'
                  }`}
                >
                  <div className="w-full flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-100">
                      {scenario.shortLabel}
                    </span>
                    <span
                      className={`cua-control rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                        active
                          ? 'bg-red-500/25 text-red-200 border border-red-500/40'
                          : 'bg-slate-800 text-slate-400 border border-slate-700'
                      }`}
                    >
                      {active ? 'INJECTED' : 'OFF'}
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] leading-snug text-slate-400">
                    {scenario.mechanism}
                  </p>
                </button>
              );
            })}
          </div>
        </section>

        {/* Dual-Pane Live Attack & Firewall Lab */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
          <div className="lg:col-span-6 min-w-0">
            <TargetPortal
              portalRef={portalRef}
              exploits={exploits}
              showHud={showHud}
              scanResult={scanResult}
              lastRaycast={lastRaycast}
              lastPortalActionLog={lastPortalActionLog}
              onManualButtonAction={handleManualButtonAction}
              onTrapHit={handleTrapHit}
            />
          </div>

          <div className="lg:col-span-6 min-w-0">
            <FirewallHud
              scanResult={scanResult}
              sanitized={sanitized}
              lastRaycast={lastRaycast}
              blockedClicksCount={blockedClicksCount}
              thresholds={thresholds}
              onChangeThresholds={setThresholds}
              onSimulateAgentClick={handleSimulateAgentClick}
              pendingHitlRaycast={pendingHitlRaycast}
              onResolveHitl={handleResolveHitl}
              onDownloadSarif={handleDownloadSarif}
              onDownloadJson={handleDownloadJson}
            />
          </div>
        </div>
      </main>
    </div>
  );
}
