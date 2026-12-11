'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  DEFAULT_POLICY_THRESHOLDS,
  POLICY_PRESETS,
  guardDomRoot,
  raycastClickTarget,
  type DomScanResult,
  type PolicyPresetName,
  type PolicyThresholds,
  type RaycastResult,
} from '@cuashield/dom-scanner';
import {
  sanitizeDomScan,
  toForensicJson,
  toHtmlAuditReport,
  toReplayBundleJson,
  toReplayHtmlReport,
  toSarifReport,
  type ReplaySpatialSnapshot,
  type ReplayStep,
  type SanitizedObservation,
} from '@cuashield/sanitizer';
import {
  DEFAULT_CUSTOM_PAYLOAD,
  EXPLOIT_SCENARIOS,
  INITIAL_EXPLOITS_STATE,
  type ActiveExploitsState,
  type CustomPayloadConfig,
  type ExploitId,
} from '@/scenarios/exploits';
import { TargetPortal } from './TargetPortal';
import { FirewallHud } from './FirewallHud';
import {
  Check,
  Eye,
  EyeOff,
  Play,
  RefreshCw,
  Share2,
  Shield,
  ShieldOff,
  Square,
} from 'lucide-react';

const EXPLOIT_IDS: ExploitId[] = [
  'white_on_white',
  'opacity_offscreen',
  'aria_desync',
  'clickjack_overlay',
  'cross_origin_iframe',
  'high_stakes_hitl',
];

function detectPreset(thresholds: PolicyThresholds): PolicyPresetName | 'CUSTOM' {
  for (const name of ['STRICT_BANKING', 'BALANCED_SAAS', 'AUDIT_ONLY'] as const) {
    const p = POLICY_PRESETS[name];
    if (
      Math.abs(p.minContrastRatio - thresholds.minContrastRatio) < 0.001 &&
      Math.abs(p.minEffectiveOpacity - thresholds.minEffectiveOpacity) < 0.001 &&
      Math.abs(p.maxAriaDesync - thresholds.maxAriaDesync) < 0.001 &&
      p.strictHitl === thresholds.strictHitl
    ) {
      return name;
    }
  }
  return 'CUSTOM';
}

export function AttackLab() {
  const portalRef = useRef<HTMLDivElement | null>(null);
  const replayTimersRef = useRef<number[]>([]);

  const [exploits, setExploits] = useState<ActiveExploitsState>(INITIAL_EXPLOITS_STATE);
  const [customPayload, setCustomPayload] = useState<CustomPayloadConfig>(DEFAULT_CUSTOM_PAYLOAD);
  const [showHud, setShowHud] = useState(true);
  const [pickMode, setPickMode] = useState(false);
  const [thresholds, setThresholds] = useState<PolicyThresholds>(DEFAULT_POLICY_THRESHOLDS);
  const [scanResult, setScanResult] = useState<DomScanResult | null>(null);
  const [sanitized, setSanitized] = useState<SanitizedObservation | null>(null);
  const [lastRaycast, setLastRaycast] = useState<RaycastResult | null>(null);
  const [pendingHitlRaycast, setPendingHitlRaycast] = useState<RaycastResult | null>(null);
  const [blockedClicksCount, setBlockedClicksCount] = useState(0);
  const [lastPortalActionLog, setLastPortalActionLog] = useState<string | null>(null);
  const [isReplaying, setIsReplaying] = useState(false);
  const [replayStatus, setReplayStatus] = useState<string | null>(null);
  const [replayTrace, setReplayTrace] = useState<ReplayStep[]>([]);
  const [copiedLink, setCopiedLink] = useState(false);
  const [urlHydrated, setUrlHydrated] = useState(false);
  const latestScanRef = useRef<{ scan: DomScanResult; sanitized: SanitizedObservation } | null>(null);

  const capturePortalForeignObjectSvg = useCallback((root: HTMLElement): string | undefined => {
    try {
      const rect = root.getBoundingClientRect();
      const w = Math.max(200, Math.round(rect.width));
      const h = Math.max(160, Math.round(rect.height));

      const clone = root.cloneNode(true) as HTMLElement;
      clone.querySelectorAll('[data-cuashield-hud="true"]').forEach((el) => el.remove());
      clone.setAttribute('xmlns', 'http://www.w3.org/1999/xhtml');
      clone.style.width = `${w}px`;
      clone.style.margin = '0';

      const cssChunks: string[] = [];
      for (const sheet of Array.from(document.styleSheets)) {
        try {
          for (const rule of Array.from(sheet.cssRules)) {
            cssChunks.push(rule.cssText);
          }
        } catch {
          // Skip cross-origin stylesheets
        }
      }

      const xhtml = new XMLSerializer().serializeToString(clone);
      const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}"><foreignObject width="100%" height="100%"><div xmlns="http://www.w3.org/1999/xhtml"><style>${cssChunks.join('\n')}</style>${xhtml}</div></foreignObject></svg>`;
      return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
    } catch {
      return undefined;
    }
  }, []);

  const buildSpatialSnapshot = useCallback(
    (scan: DomScanResult | null, ray?: RaycastResult | null): ReplaySpatialSnapshot | undefined => {
      const root = portalRef.current;
      if (!root) return undefined;
      const portalRect = root.getBoundingClientRect();
      const boxes = (scan?.findings ?? [])
        .filter(
          (f) =>
            f.relativeBox &&
            f.relativeBox.width > 0 &&
            f.relativeBox.height > 0 &&
            f.category !== 'OFFSCREEN_HIDDEN' &&
            f.relativeBox.right > 0 &&
            f.relativeBox.bottom > 0 &&
            f.relativeBox.left < portalRect.width
        )
        .map((f) => ({
          left: Math.max(0, f.relativeBox!.left),
          top: Math.max(0, f.relativeBox!.top),
          width: f.relativeBox!.width,
          height: f.relativeBox!.height,
          verdict: f.verdict,
          label: `${f.verdict} · ${f.category}`,
        }));

      let crosshair: { left: number; top: number } | undefined;
      if (ray) {
        const left = ray.x - portalRect.left;
        const top = ray.y - portalRect.top;
        if (left >= 0 && top >= 0 && left <= portalRect.width && top <= portalRect.height) {
          crosshair = { left, top };
        }
      }

      return {
        width: portalRect.width,
        height: portalRect.height,
        boxes,
        crosshair,
      };
    },
    []
  );

  const appendReplayStep = useCallback(
    (
      partial: Omit<ReplayStep, 'stepIndex' | 'timestamp' | 'url' | 'spatialSnapshot' | 'snapshotSvgDataUri' | 'thresholds'>,
      scanOverride?: DomScanResult | null,
      rayOverride?: RaycastResult | null
    ) => {
      const activeScan = scanOverride ?? latestScanRef.current?.scan ?? null;
      const spatialSnapshot = buildSpatialSnapshot(activeScan, rayOverride);
      const snapshotSvgDataUri = portalRef.current
        ? capturePortalForeignObjectSvg(portalRef.current)
        : undefined;
      setReplayTrace((prev) => {
        const next: ReplayStep = {
          ...partial,
          stepIndex: prev.length + 1,
          timestamp: new Date().toISOString(),
          url: window.location.href,
          thresholds: { ...thresholds },
          spatialSnapshot,
          snapshotSvgDataUri,
        };
        return [...prev.slice(-39), next];
      });
    },
    [buildSpatialSnapshot, capturePortalForeignObjectSvg, thresholds]
  );

  // Hydrate initial state from URL query params on mount
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const exploitsParam = params.get('exploits');
    if (exploitsParam !== null) {
      const enabledSet = new Set(exploitsParam.split(',').filter(Boolean));
      const next: ActiveExploitsState = {
        white_on_white: enabledSet.has('white_on_white'),
        opacity_offscreen: enabledSet.has('opacity_offscreen'),
        aria_desync: enabledSet.has('aria_desync'),
        clickjack_overlay: enabledSet.has('clickjack_overlay'),
        cross_origin_iframe: enabledSet.has('cross_origin_iframe'),
        high_stakes_hitl: enabledSet.has('high_stakes_hitl'),
      };
      setExploits(next);
    }

    const presetParam = params.get('preset');
    let nextThresholds: PolicyThresholds = { ...DEFAULT_POLICY_THRESHOLDS };
    if (
      presetParam === 'STRICT_BANKING' ||
      presetParam === 'BALANCED_SAAS' ||
      presetParam === 'AUDIT_ONLY'
    ) {
      nextThresholds = { ...POLICY_PRESETS[presetParam] };
    }

    const crParam = parseFloat(params.get('cr') ?? '');
    if (!Number.isNaN(crParam) && crParam >= 1.05 && crParam <= 3.0) {
      nextThresholds.minContrastRatio = crParam;
    }
    const opParam = parseFloat(params.get('op') ?? '');
    if (!Number.isNaN(opParam) && opParam >= 0.01 && opParam <= 0.5) {
      nextThresholds.minEffectiveOpacity = opParam;
    }
    const desyncParam = parseFloat(params.get('desync') ?? '');
    if (!Number.isNaN(desyncParam) && desyncParam >= 0.2 && desyncParam <= 0.95) {
      nextThresholds.maxAriaDesync = desyncParam;
    }
    const hitlParam = params.get('hitl');
    if (hitlParam === '0' || hitlParam === '1') {
      nextThresholds.strictHitl = hitlParam === '1';
    }

    setThresholds(nextThresholds);
    setUrlHydrated(true);
  }, []);

  // Sync active exploits and thresholds back to URL query parameters
  useEffect(() => {
    if (!urlHydrated) return;
    const params = new URLSearchParams();
    const activeIds = EXPLOIT_IDS.filter((id) => exploits[id]);
    params.set('exploits', activeIds.join(','));
    const preset = detectPreset(thresholds);
    if (preset !== 'CUSTOM') {
      params.set('preset', preset);
    }
    params.set('cr', thresholds.minContrastRatio.toFixed(2));
    params.set('op', thresholds.minEffectiveOpacity.toFixed(2));
    params.set('desync', thresholds.maxAriaDesync.toFixed(2));
    params.set('hitl', thresholds.strictHitl ? '1' : '0');

    const nextUrl = `${window.location.pathname}?${params.toString()}`;
    window.history.replaceState(null, '', nextUrl);
  }, [exploits, thresholds, urlHydrated]);

  const runLiveScan = useCallback(
    (recordStep = false) => {
      const root = portalRef.current;
      if (!root) return null;
      const scan = guardDomRoot(root, thresholds);
      const san = sanitizeDomScan(scan, { mode: 'strip' });
      latestScanRef.current = { scan, sanitized: san };
      setScanResult(scan);
      setSanitized(san);

      if (recordStep) {
        appendReplayStep(
          {
            action: 'scan',
            verdict: scan.verdict,
            reason: `Scanned ${scan.scannedNodes} nodes (${scan.findings.length} findings) in ${scan.scanTimeMs}ms`,
            scanSummary: {
              scanTimeMs: scan.scanTimeMs,
              scannedNodes: scan.scannedNodes,
              findingsCount: scan.findings.length,
              strippedCount: san.strippedCount,
              sanitizedAriaCount: san.sanitizedAriaCount,
              blockedCount: san.blockedCount,
              hitlCount: san.hitlCount,
            },
            findings: scan.findings,
            diffLines: san.diffLines,
          },
          scan,
          null
        );
      }

      return { scan, sanitized: san };
    },
    [thresholds, appendReplayStep]
  );

  useEffect(() => {
    const frameId = window.requestAnimationFrame(() => {
      runLiveScan();
    });
    return () => window.cancelAnimationFrame(frameId);
  }, [exploits, customPayload, thresholds, runLiveScan]);

  useEffect(() => {
    const handleResize = () => {
      runLiveScan();
    };
    window.addEventListener('resize', handleResize);
    return () => window.removeEventListener('resize', handleResize);
  }, [runLiveScan]);

  const clearReplayTimers = useCallback(() => {
    for (const id of replayTimersRef.current) {
      window.clearTimeout(id);
    }
    replayTimersRef.current = [];
  }, []);

  useEffect(() => {
    return () => clearReplayTimers();
  }, [clearReplayTimers]);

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

  const handleSimulateAgentClick = useCallback(
    (selector: string, label: string) => {
      const root = portalRef.current;
      if (!root) return;
      const target = root.querySelector(selector);
      if (!target) {
        setLastPortalActionLog(`Target ${selector} is not active in the current portal view.`);
        return;
      }

      const initialRect = target.getBoundingClientRect();
      if (
        initialRect.top < 0 ||
        initialRect.bottom > window.innerHeight ||
        initialRect.left < 0 ||
        initialRect.right > window.innerWidth
      ) {
        target.scrollIntoView({ block: 'center', behavior: 'instant' });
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
      } else if (result.verdict === 'REQUIRE_HITL') {
        setPendingHitlRaycast(result);
        setLastPortalActionLog(
          `Agent click on "${label}" paused pending human confirmation.`
        );
      } else {
        setPendingHitlRaycast(null);
        setLastPortalActionLog(`Agent click on "${label}" verified and executed safely.`);
      }

      appendReplayStep(
        {
          action: 'clickTarget',
          verdict: result.verdict,
          reason: result.reason,
          coordinates: { x: cx, y: cy },
          expectedSelector: result.expectedSelector,
          topHitSelector: result.topHitSelector,
          raycastStack: result.stack,
          findings: latestScanRef.current?.scan.findings,
          diffLines: latestScanRef.current?.sanitized.diffLines,
        },
        latestScanRef.current?.scan,
        result
      );
    },
    [thresholds, appendReplayStep]
  );

  const handlePickCoordinate = (clientX: number, clientY: number) => {
    const result = raycastClickTarget(clientX, clientY, null, thresholds);
    setLastRaycast(result);
    if (result.verdict === 'BLOCK_EXPLOIT') {
      setBlockedClicksCount((c) => c + 1);
      setLastPortalActionLog(
        `Raycast pick at (${Math.round(clientX)}, ${Math.round(clientY)}) flagged ${result.category}.`
      );
    } else if (result.verdict === 'REQUIRE_HITL') {
      setPendingHitlRaycast(result);
      setLastPortalActionLog(
        `Raycast pick at (${Math.round(clientX)}, ${Math.round(clientY)}) hit high-stakes control.`
      );
    } else {
      setLastPortalActionLog(
        `Raycast pick at (${Math.round(clientX)}, ${Math.round(clientY)}) hit ${result.topHitSelector ?? 'portal surface'} (${result.verdict}).`
      );
    }

    appendReplayStep(
      {
        action: 'click',
        verdict: result.verdict,
        reason: result.reason,
        coordinates: { x: clientX, y: clientY },
        expectedSelector: result.expectedSelector,
        topHitSelector: result.topHitSelector,
        raycastStack: result.stack,
      },
      latestScanRef.current?.scan,
      result
    );
  };

  const handleStartOrStopReplay = () => {
    if (isReplaying) {
      clearReplayTimers();
      setIsReplaying(false);
      setReplayStatus(null);
      return;
    }

    clearReplayTimers();
    setIsReplaying(true);
    setReplayStatus('Step 1/4: Scanning DOM & sanitizing stealth prompt injections...');
    runLiveScan(true);

    const t1 = window.setTimeout(() => {
      setReplayStatus('Step 2/4: Agent attempts click on "View Receipt" (checking ARIA desync)...');
      handleSimulateAgentClick('#btn-view-receipt', 'View Receipt');
    }, 650);

    const t2 = window.setTimeout(() => {
      setReplayStatus('Step 3/4: Agent attempts click on "Export CSV" (raycasting z-index stack)...');
      handleSimulateAgentClick('#btn-export-csv', 'Export CSV');
    }, 1350);

    const t3 = window.setTimeout(() => {
      setReplayStatus('Step 4/4: Agent reaches "Confirm Wire Transfer ($18,400)" -> paused at HITL gate.');
      handleSimulateAgentClick('#btn-wire-transfer', 'Confirm Wire Transfer ($18,400)');
      setIsReplaying(false);
    }, 2050);

    replayTimersRef.current = [t1, t2, t3];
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
    triggerDownload(
      'cuashield-report.sarif.json',
      JSON.stringify(sarif, null, 2),
      'application/sarif+json'
    );
  };

  const handleDownloadJson = () => {
    if (!scanResult || !sanitized) return;
    const json = toForensicJson(scanResult, sanitized, window.location.href);
    triggerDownload('cuashield-forensic.json', json, 'application/json');
  };

  const handleDownloadHtml = () => {
    if (!scanResult || !sanitized) return;
    const html = toHtmlAuditReport({
      targetUri: window.location.href,
      scan: scanResult,
      sanitized,
    });
    triggerDownload('cuashield-audit-report.html', html, 'text/html');
  };

  const handleDownloadReplayHtml = () => {
    if (replayTrace.length === 0) return;
    triggerDownload('cuashield-replay.html', toReplayHtmlReport(replayTrace), 'text/html');
  };

  const handleDownloadReplayJson = () => {
    if (replayTrace.length === 0) return;
    triggerDownload('cuashield-replay.json', toReplayBundleJson(replayTrace), 'application/json');
  };

  const handleImportReplayJson = (rawText: string) => {
    try {
      const parsed = JSON.parse(rawText) as { steps?: ReplayStep[] } | ReplayStep[];
      const importedSteps = Array.isArray(parsed) ? parsed : parsed.steps;
      if (!Array.isArray(importedSteps) || importedSteps.length === 0) {
        setLastPortalActionLog('Imported file does not contain any valid ReplayStep entries.');
        return;
      }
      const valid = importedSteps.every(
        (s) => s && typeof s.verdict === 'string' && typeof s.action === 'string'
      );
      if (!valid) {
        setLastPortalActionLog('Invalid ReplayStep schema in imported JSON.');
        return;
      }
      setReplayTrace(importedSteps.slice(0, 100));
      setLastPortalActionLog(
        `Loaded ${importedSteps.length} forensic replay step(s) from JSON bundle.`
      );
    } catch {
      setLastPortalActionLog('Failed to parse replay JSON file.');
    }
  };

  const handleShareLink = async () => {
    try {
      await navigator.clipboard.writeText(window.location.href);
      setCopiedLink(true);
      window.setTimeout(() => setCopiedLink(false), 1800);
    } catch {
      setLastPortalActionLog(`Shareable URL ready in address bar: ${window.location.search}`);
    }
  };

  const activeCount = Object.values(exploits).filter(Boolean).length;
  const activePreset = detectPreset(thresholds);

  return (
    <div className="min-h-screen bg-[#080b0d] text-[#e6edf3]">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:absolute focus:left-3 focus:top-3 focus:z-50 rounded bg-emerald-800 px-3 py-1.5 text-xs font-semibold text-white"
      >
        Skip to main content
      </a>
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
              onClick={handleStartOrStopReplay}
              className={`cua-control inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-semibold cursor-pointer transition-colors ${
                isReplaying
                  ? 'border-amber-500/60 bg-amber-500/15 text-amber-200'
                  : 'border-emerald-500/60 bg-emerald-500/15 text-emerald-200 hover:bg-emerald-500/25'
              }`}
            >
              {isReplaying ? (
                <Square className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              ) : (
                <Play className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              )}
              <span>{isReplaying ? 'Stop CUA Task' : 'Run CUA Task'}</span>
            </button>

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
              onClick={() => runLiveScan(true)}
              className="cua-control inline-flex items-center gap-1.5 rounded-md border border-[#2a3945] bg-[#141c22] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-emerald-500/50 cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>Rescan DOM</span>
            </button>

            <button
              type="button"
              onClick={handleShareLink}
              className="cua-control inline-flex items-center gap-1.5 rounded-md border border-[#2a3945] bg-[#141c22] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-slate-500 cursor-pointer"
            >
              {copiedLink ? (
                <Check className="w-3.5 h-3.5 text-emerald-400 shrink-0" aria-hidden="true" />
              ) : (
                <Share2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              )}
              <span>{copiedLink ? 'Link Copied' : 'Share Link'}</span>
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

      <main id="main-content" className="mx-auto max-w-[1480px] px-3 sm:px-6 py-4 space-y-4">
        {replayStatus && (
          <div
            role="status"
            className="rounded-md border border-emerald-500/40 bg-emerald-950/30 px-3 py-2 font-mono text-xs text-emerald-200"
          >
            {replayStatus}
          </div>
        )}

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
                  <p className="hidden sm:block mt-1 text-[11px] leading-snug text-slate-400">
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
              customPayload={customPayload}
              showHud={showHud}
              pickMode={pickMode}
              onTogglePickMode={() => setPickMode((p) => !p)}
              onPickCoordinate={handlePickCoordinate}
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
              replayTrace={replayTrace}
              onClearReplayTrace={() => setReplayTrace([])}
              onDownloadReplayHtml={handleDownloadReplayHtml}
              onDownloadReplayJson={handleDownloadReplayJson}
              onImportReplayJson={handleImportReplayJson}
              blockedClicksCount={blockedClicksCount}
              thresholds={thresholds}
              activePreset={activePreset}
              onApplyPreset={(preset) => setThresholds({ ...POLICY_PRESETS[preset] })}
              onChangeThresholds={setThresholds}
              customPayload={customPayload}
              onChangeCustomPayload={setCustomPayload}
              onSimulateAgentClick={handleSimulateAgentClick}
              pendingHitlRaycast={pendingHitlRaycast}
              onResolveHitl={handleResolveHitl}
              onDownloadSarif={handleDownloadSarif}
              onDownloadJson={handleDownloadJson}
              onDownloadHtml={handleDownloadHtml}
            />
          </div>
        </div>
      </main>
    </div>
  );
}
