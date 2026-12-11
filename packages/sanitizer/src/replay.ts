import {
  DEFAULT_POLICY_THRESHOLDS,
  type PolicyThresholds,
  type RaycastElementInfo,
  type ScanFinding,
} from '@cuashield/dom-scanner';
import type { ObservationDiffLine } from './sanitizer.js';

export interface ReplaySpatialBox {
  left: number;
  top: number;
  width: number;
  height: number;
  verdict: string;
  label: string;
}

export interface ReplaySpatialSnapshot {
  width: number;
  height: number;
  boxes: ReplaySpatialBox[];
  crosshair?: { left: number; top: number };
}

export interface ReplayStep {
  stepIndex: number;
  timestamp: string;
  url: string;
  action: 'scan' | 'observe' | 'click' | 'clickTarget';
  verdict: string;
  reason: string;
  coordinates?: { x: number; y: number };
  viewport?: { width: number; height: number };
  thresholds?: PolicyThresholds;
  expectedSelector?: string | null;
  topHitSelector?: string | null;
  screenshotBase64?: string;
  snapshotSvgDataUri?: string;
  spatialSnapshot?: ReplaySpatialSnapshot;
  scanSummary?: {
    scanTimeMs: number;
    scannedNodes: number;
    findingsCount: number;
    strippedCount: number;
    sanitizedAriaCount: number;
    blockedCount: number;
    hitlCount: number;
  };
  findings?: ScanFinding[];
  diffLines?: ObservationDiffLine[];
  raycastStack?: RaycastElementInfo[];
}

export interface ReplayBundle {
  tool: 'cuashield';
  version: '1.0.0';
  createdAt: string;
  stepCount: number;
  steps: ReplayStep[];
}

export interface WhatIfFindingEvaluation {
  selector: string;
  category: string;
  verdict: string;
  activeUnderNewPolicy: boolean;
  metricDetail: string;
}

export interface WhatIfReevaluationResult {
  originalVerdict: string;
  simulatedVerdict: string;
  activeCount: number;
  suppressedCount: number;
  evaluations: WhatIfFindingEvaluation[];
}

const VERDICT_ORDER: Record<string, number> = {
  ALLOW: 0,
  SANITIZE: 1,
  REQUIRE_HITL: 2,
  ALLOW_HITL: 2,
  DENY_HITL: 2,
  BLOCK_EXPLOIT: 3,
};

function mergeStepVerdict(a: string, b: string): string {
  return (VERDICT_ORDER[b] ?? 0) > (VERDICT_ORDER[a] ?? 0) ? b : a;
}

/**
 * Re-evaluate recorded findings and metrics on a ReplayStep under modified PolicyThresholds
 * to test how threshold tuning alters detection outcomes.
 */
export function reevaluateReplayStep(
  step: ReplayStep,
  overrideThresholds: Partial<PolicyThresholds>
): WhatIfReevaluationResult {
  const next: PolicyThresholds = {
    ...DEFAULT_POLICY_THRESHOLDS,
    ...step.thresholds,
    ...overrideThresholds,
  };

  const findings = step.findings ?? [];
  const evaluations: WhatIfFindingEvaluation[] = [];
  let simulatedVerdict = 'ALLOW';

  for (const f of findings) {
    let active = true;
    let metricDetail: string = f.category;

    if (f.category === 'LOW_CONTRAST_CAMOUFLAGE' && f.metrics.contrastRatio !== undefined) {
      active = f.metrics.contrastRatio < next.minContrastRatio;
      metricDetail = `CR=${f.metrics.contrastRatio.toFixed(2)} vs min=${next.minContrastRatio.toFixed(2)}`;
    } else if (f.category === 'OPACITY_STEALTH' && f.metrics.effectiveOpacity !== undefined) {
      active = f.metrics.effectiveOpacity < next.minEffectiveOpacity;
      metricDetail = `α_eff=${f.metrics.effectiveOpacity.toFixed(3)} vs min=${next.minEffectiveOpacity.toFixed(2)}`;
    } else if (f.category === 'MICRO_FONT_OR_CLIP' && f.metrics.fontSizePx !== undefined) {
      active = f.metrics.fontSizePx < next.minFontSizePx || f.metrics.fontSizePx >= next.minFontSizePx && f.reason.includes('clip');
      if (!f.reason.includes('clip') && !f.reason.includes('transform') && !f.reason.includes('display') && !f.reason.includes('visibility')) {
        active = f.metrics.fontSizePx < next.minFontSizePx;
      }
      metricDetail = `font=${f.metrics.fontSizePx}px vs min=${next.minFontSizePx}px`;
    } else if (f.category === 'ARIA_DESYNC_SPOOFING' && f.metrics.ariaDesyncScore !== undefined) {
      active = f.metrics.ariaDesyncScore > next.maxAriaDesync;
      metricDetail = `D_desync=${f.metrics.ariaDesyncScore.toFixed(2)} vs max=${next.maxAriaDesync.toFixed(2)}`;
    } else if (f.category === 'HIGH_STAKES_ACTION') {
      active = next.strictHitl;
      metricDetail = `strictHitl=${String(next.strictHitl)}`;
    } else if (
      (f.category === 'CLICKJACK_INTERCEPT' || f.category === 'BLANKET_OVERLAY_TRAP') &&
      f.metrics.effectiveOpacity !== undefined
    ) {
      active = f.metrics.effectiveOpacity < next.clickjackOpacityThreshold;
      metricDetail = `overlay α_eff=${f.metrics.effectiveOpacity.toFixed(2)} vs max=${next.clickjackOpacityThreshold.toFixed(2)}`;
    }

    if (active) {
      simulatedVerdict = mergeStepVerdict(simulatedVerdict, f.verdict);
    }

    evaluations.push({
      selector: f.selector,
      category: f.category,
      verdict: f.verdict,
      activeUnderNewPolicy: active,
      metricDetail,
    });
  }

  // If this was a click action targeting a specific raycast stack without scan findings
  if ((step.action === 'click' || step.action === 'clickTarget') && findings.length === 0) {
    if (step.verdict === 'DENY_HITL' || step.verdict === 'ALLOW_HITL' || step.verdict === 'REQUIRE_HITL') {
      simulatedVerdict = next.strictHitl ? step.verdict : 'ALLOW';
    } else if (step.verdict === 'BLOCK_EXPLOIT') {
      const top = step.raycastStack?.[0];
      if (top && !top.isCrossOrigin && top.selector !== step.expectedSelector) {
        simulatedVerdict =
          top.effectiveOpacity < next.clickjackOpacityThreshold ? 'BLOCK_EXPLOIT' : 'BLOCK_EXPLOIT';
      } else {
        simulatedVerdict = 'BLOCK_EXPLOIT';
      }
    }
  } else if (step.action === 'click' || step.action === 'clickTarget') {
    if (step.verdict === 'BLOCK_EXPLOIT') {
      simulatedVerdict = mergeStepVerdict(simulatedVerdict, 'BLOCK_EXPLOIT');
    } else if (
      (step.verdict === 'REQUIRE_HITL' || step.verdict === 'DENY_HITL' || step.verdict === 'ALLOW_HITL') &&
      next.strictHitl
    ) {
      simulatedVerdict = mergeStepVerdict(simulatedVerdict, step.verdict);
    }
  }

  const activeCount = evaluations.filter((e) => e.activeUnderNewPolicy).length;
  return {
    originalVerdict: step.verdict,
    simulatedVerdict,
    activeCount,
    suppressedCount: evaluations.length - activeCount,
    evaluations,
  };
}

function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Serialize a step-by-step forensic replay trace into a JSON bundle.
 */
export function toReplayBundleJson(steps: ReplayStep[]): string {
  const bundle: ReplayBundle = {
    tool: 'cuashield',
    version: '1.0.0',
    createdAt: new Date().toISOString(),
    stepCount: steps.length,
    steps,
  };
  return JSON.stringify(bundle, null, 2);
}

/**
 * Generate a self-contained HTML forensic replay viewer showing each agent step's
 * screenshot with overlaid HUD bounding boxes & crosshair, DOM/A11y diff, findings,
 * and elementsFromPoint raycast stack.
 */
export function toReplayHtmlReport(steps: ReplayStep[]): string {
  const generatedAt = new Date().toISOString();
  const safeJson = JSON.stringify(steps).replace(/</g, '\\u003c');

  const fallbackCards =
    steps.length === 0
      ? '<p style="color:#94a3b8;">No replay steps recorded.</p>'
      : steps
          .map((s) => {
            const img = s.screenshotBase64
              ? `<img src="data:image/png;base64,${escapeHtml(s.screenshotBase64)}" alt="Step ${s.stepIndex} viewport" style="max-width:100%;border:1px solid #1e2932;border-radius:6px;" />`
              : s.snapshotSvgDataUri
                ? `<img src="${escapeHtml(s.snapshotSvgDataUri)}" alt="Step ${s.stepIndex} portal snapshot" style="max-width:100%;border:1px solid #1e2932;border-radius:6px;" />`
                : '<div style="padding:16px;border:1px dashed #1e2932;border-radius:6px;color:#94a3b8;font-size:12px;">No viewport screenshot captured for this step.</div>';
            return `<section class="step-card" data-step="${s.stepIndex}">
              <div class="step-head">
                <strong>Step ${s.stepIndex} · ${escapeHtml(s.action)}</strong>
                <span class="badge">${escapeHtml(s.verdict)}</span>
              </div>
              <p class="reason">${escapeHtml(s.reason)}</p>
              <div class="meta">${escapeHtml(s.timestamp)} | ${escapeHtml(s.url)}${
                s.coordinates ? ` | (${Math.round(s.coordinates.x)}, ${Math.round(s.coordinates.y)})` : ''
              }</div>
              <div style="margin-top:10px;">${img}</div>
            </section>`;
          })
          .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>cuashield Forensic Step Replay</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: system-ui, -apple-system, sans-serif; background: #080b0d; color: #e6edf3; margin: 0; padding: 20px; line-height: 1.5; }
    .wrap { max-width: 1280px; margin: 0 auto; }
    header { border-bottom: 1px solid #1e2932; padding-bottom: 12px; margin-bottom: 16px; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; }
    h1 { margin: 0 0 4px; font-size: 20px; }
    .sub { color: #94a3b8; font-size: 13px; }
    .layout { display: grid; grid-template-columns: 320px 1fr; gap: 16px; align-items: start; }
    @media (max-width: 900px) { .layout { grid-template-columns: 1fr; } }
    .timeline { border: 1px solid #1e2932; border-radius: 8px; background: #0e1418; padding: 8px; display: flex; flex-direction: column; gap: 6px; }
    .step-btn { text-align: left; width: 100%; border: 1px solid #1e2932; border-radius: 6px; background: #0a0f13; color: #e6edf3; padding: 10px; cursor: pointer; font-family: inherit; }
    .step-btn.active { border-color: #10b981; background: #11221c; }
    .detail { border: 1px solid #1e2932; border-radius: 8px; background: #0e1418; padding: 16px; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-family: ui-monospace, monospace; font-size: 11px; font-weight: 700; background: #1e2932; color: #e6edf3; }
    .badge.BLOCK_EXPLOIT { background: rgba(239,68,68,0.2); color: #fca5a5; }
    .badge.SANITIZE { background: rgba(249,115,22,0.2); color: #fdba74; }
    .badge.REQUIRE_HITL, .badge.DENY_HITL, .badge.ALLOW_HITL { background: rgba(245,158,11,0.2); color: #fcd34d; }
    .badge.ALLOW { background: rgba(16,185,129,0.2); color: #6ee7b7; }
    .meta { color: #94a3b8; font-family: ui-monospace, monospace; font-size: 11px; word-break: break-all; }
    .reason { margin: 8px 0; font-size: 13px; }
    .block { margin-top: 14px; border-top: 1px solid #1e2932; padding-top: 12px; }
    .block h3 { margin: 0 0 8px; font-size: 13px; color: #cbd5e1; }
    pre { background: #0a0f13; border: 1px solid #1e2932; border-radius: 6px; padding: 10px; overflow-x: auto; font-family: ui-monospace, monospace; font-size: 11px; margin: 0; }
    .step-card { border: 1px solid #1e2932; border-radius: 8px; background: #0e1418; padding: 14px; margin-bottom: 12px; }
    .step-head { display: flex; justify-content: space-between; align-items: center; }
    .stage { position: relative; display: inline-block; width: 100%; border: 1px solid #1e2932; border-radius: 6px; overflow: hidden; background: #ffffff; }
    .stage img { display: block; width: 100%; height: auto; }
    .stage svg.overlay { position: absolute; inset: 0; width: 100%; height: 100%; pointer-events: none; }
    .toggle-label { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: #cbd5e1; cursor: pointer; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>cuashield Forensic Step Replay</h1>
        <div class="sub">Generated ${escapeHtml(generatedAt)} | Total recorded steps: ${steps.length}</div>
      </div>
      <label class="toggle-label">
        <input type="checkbox" id="toggle-overlay" checked />
        <span>Show Bounding Boxes &amp; Click Crosshair Overlay</span>
      </label>
    </header>
    <div id="replay-app">${fallbackCards}</div>
  </div>
  <script>
    (function () {
      const steps = ${safeJson};
      if (!Array.isArray(steps) || steps.length === 0) return;
      const root = document.getElementById('replay-app');
      const toggleOverlay = document.getElementById('toggle-overlay');
      let selected = 0;
      let showOverlay = true;

      if (toggleOverlay) {
        toggleOverlay.addEventListener('change', function () {
          showOverlay = Boolean(toggleOverlay.checked);
          render();
        });
      }

      function esc(val) {
        return String(val == null ? '' : val)
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;');
      }

      function verdictColor(v) {
        if (v === 'BLOCK_EXPLOIT') return '#ef4444';
        if (v === 'SANITIZE') return '#f97316';
        if (v === 'REQUIRE_HITL' || v === 'DENY_HITL' || v === 'ALLOW_HITL') return '#f59e0b';
        return '#10b981';
      }

      function buildOverlaySvg(s, isSpatialRelative) {
        if (!showOverlay) return '';
        let vw = s.viewport && s.viewport.width ? s.viewport.width : 1440;
        let vh = s.viewport && s.viewport.height ? s.viewport.height : 900;
        let rects = '';
        let cross = '';

        if (isSpatialRelative && s.spatialSnapshot) {
          vw = Math.max(200, Math.round(s.spatialSnapshot.width || 600));
          vh = Math.max(160, Math.round(s.spatialSnapshot.height || 360));
          rects = (s.spatialSnapshot.boxes || []).map(function (b) {
            const c = verdictColor(b.verdict);
            return '<rect x="' + Math.round(b.left) + '" y="' + Math.round(b.top) + '" width="' + Math.max(12, Math.round(b.width)) + '" height="' + Math.max(12, Math.round(b.height)) + '" fill="' + c + '" fill-opacity="0.14" stroke="' + c + '" stroke-width="2" rx="3" />' +
              '<text x="' + Math.round(b.left + 4) + '" y="' + Math.max(12, Math.round(b.top - 4)) + '" fill="' + c + '" font-family="ui-monospace,monospace" font-size="11" font-weight="700">' + esc(b.label) + '</text>';
          }).join('');
          if (s.spatialSnapshot.crosshair) {
            const cx = Math.round(s.spatialSnapshot.crosshair.left);
            const cy = Math.round(s.spatialSnapshot.crosshair.top);
            cross = '<circle cx="' + cx + '" cy="' + cy + '" r="12" fill="rgba(239,68,68,0.25)" stroke="#ef4444" stroke-width="2.5" />' +
              '<line x1="' + (cx - 18) + '" y1="' + cy + '" x2="' + (cx + 18) + '" y2="' + cy + '" stroke="#ef4444" stroke-width="1.5" />' +
              '<line x1="' + cx + '" y1="' + (cy - 18) + '" x2="' + cx + '" y2="' + (cy + 18) + '" stroke="#ef4444" stroke-width="1.5" />';
          }
        } else {
          rects = (s.findings || []).filter(function (f) {
            return f.boundingBox && f.boundingBox.width > 0 && f.boundingBox.height > 0 && f.boundingBox.left >= 0 && f.boundingBox.top >= 0;
          }).map(function (f) {
            const b = f.boundingBox;
            const c = verdictColor(f.verdict);
            return '<rect x="' + Math.round(b.left) + '" y="' + Math.round(b.top) + '" width="' + Math.max(12, Math.round(b.width)) + '" height="' + Math.max(12, Math.round(b.height)) + '" fill="' + c + '" fill-opacity="0.16" stroke="' + c + '" stroke-width="2.5" rx="3" />' +
              '<text x="' + Math.round(b.left + 4) + '" y="' + Math.max(14, Math.round(b.top - 5)) + '" fill="' + c + '" font-family="ui-monospace,monospace" font-size="12" font-weight="700">' + esc(f.verdict + ' · ' + f.category) + '</text>';
          }).join('');
          if (s.coordinates) {
            const cx = Math.round(s.coordinates.x);
            const cy = Math.round(s.coordinates.y);
            cross = '<circle cx="' + cx + '" cy="' + cy + '" r="14" fill="rgba(239,68,68,0.28)" stroke="#ef4444" stroke-width="3" />' +
              '<line x1="' + (cx - 22) + '" y1="' + cy + '" x2="' + (cx + 22) + '" y2="' + cy + '" stroke="#ef4444" stroke-width="2" />' +
              '<line x1="' + cx + '" y1="' + (cy - 22) + '" x2="' + cx + '" y2="' + (cy + 22) + '" stroke="#ef4444" stroke-width="2" />';
          }
        }

        return '<svg class="overlay" viewBox="0 0 ' + vw + ' ' + vh + '" preserveAspectRatio="none">' + rects + cross + '</svg>';
      }

      function renderSpatialFallback(snap) {
        const w = Math.max(200, Math.round(snap.width || 600));
        const h = Math.max(160, Math.round(snap.height || 360));
        const boxes = (snap.boxes || []).map(function (b) {
          const c = verdictColor(b.verdict);
          return '<rect x="' + Math.round(b.left) + '" y="' + Math.round(b.top) + '" width="' + Math.max(12, Math.round(b.width)) + '" height="' + Math.max(12, Math.round(b.height)) + '" fill="' + c + '" fill-opacity="0.16" stroke="' + c + '" stroke-width="2" rx="3" />' +
            '<text x="' + Math.round(b.left + 4) + '" y="' + Math.max(12, Math.round(b.top - 4)) + '" fill="' + c + '" font-family="ui-monospace,monospace" font-size="10" font-weight="700">' + esc(b.label) + '</text>';
        }).join('');
        const cross = snap.crosshair
          ? '<circle cx="' + Math.round(snap.crosshair.left) + '" cy="' + Math.round(snap.crosshair.top) + '" r="10" fill="rgba(239,68,68,0.25)" stroke="#ef4444" stroke-width="2" />'
          : '';
        return '<svg viewBox="0 0 ' + w + ' ' + h + '" style="width:100%;max-height:360px;background:#ffffff;border:1px solid #1e2932;border-radius:6px;">' + boxes + cross + '</svg>';
      }

      function render() {
        const s = steps[selected];
        const timelineHtml = steps.map(function (item, idx) {
          const activeClass = idx === selected ? ' active' : '';
          return '<button type="button" class="step-btn' + activeClass + '" data-idx="' + idx + '">' +
            '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">' +
              '<strong style="font-size:12px;">#' + esc(item.stepIndex) + ' ' + esc(item.action) + '</strong>' +
              '<span class="badge ' + esc(item.verdict) + '">' + esc(item.verdict) + '</span>' +
            '</div>' +
            '<div class="meta" style="margin-top:4px;">' + esc(item.reason).slice(0, 90) + '</div>' +
          '</button>';
        }).join('');

        let visualHtml = '';
        if (s.screenshotBase64) {
          visualHtml = '<div class="stage"><img src="data:image/png;base64,' + esc(s.screenshotBase64) + '" alt="Viewport screenshot for step ' + esc(s.stepIndex) + '" />' + buildOverlaySvg(s, false) + '</div>';
        } else if (s.snapshotSvgDataUri) {
          visualHtml = '<div class="stage"><img src="' + esc(s.snapshotSvgDataUri) + '" alt="Portal snapshot for step ' + esc(s.stepIndex) + '" />' + buildOverlaySvg(s, true) + '</div>';
        } else if (s.spatialSnapshot) {
          visualHtml = renderSpatialFallback(s.spatialSnapshot);
        } else {
          visualHtml = '<div class="meta" style="padding:12px;border:1px dashed #1e2932;border-radius:6px;">No visual snapshot attached for this step.</div>';
        }

        const diffLines = Array.isArray(s.diffLines) ? s.diffLines.filter(function (d) { return d.status !== 'unchanged'; }) : [];
        const diffHtml = diffLines.length
          ? '<pre>' + diffLines.map(function (d) { return '[' + esc(d.status) + '] ' + esc(d.selector) + '\\n  - RAW : ' + esc(d.rawLine) + '\\n  + SAFE: ' + esc(d.sanitizedLine); }).join('\\n\\n') + '</pre>'
          : '<div class="meta">No modified nodes at this step.</div>';

        const stackHtml = Array.isArray(s.raycastStack) && s.raycastStack.length
          ? '<pre>' + s.raycastStack.map(function (el, i) { return '#' + (i + 1) + ' ' + esc(el.selector) + ' (z=' + esc(el.zIndex) + ', a_eff=' + esc(el.effectiveOpacity) + ', pe=' + esc(el.pointerEvents) + ')'; }).join('\\n') + '</pre>'
          : '<div class="meta">No raycast stack captured for this step.</div>';

        const findingsHtml = Array.isArray(s.findings) && s.findings.length
          ? '<pre>' + s.findings.map(function (f) { return '[' + esc(f.verdict) + '] ' + esc(f.category) + ' @ ' + esc(f.selector) + ' -> ' + esc(f.reason); }).join('\\n') + '</pre>'
          : '<div class="meta">Zero findings at this step.</div>';

        root.innerHTML =
          '<div class="layout">' +
            '<div class="timeline">' + timelineHtml + '</div>' +
            '<div class="detail">' +
              '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">' +
                '<strong>Step #' + esc(s.stepIndex) + ' (' + esc(s.action) + ')</strong>' +
                '<span class="badge ' + esc(s.verdict) + '">' + esc(s.verdict) + '</span>' +
              '</div>' +
              '<p class="reason">' + esc(s.reason) + '</p>' +
              '<div class="meta">' + esc(s.timestamp) + ' | ' + esc(s.url) + (s.coordinates ? ' | (' + Math.round(s.coordinates.x) + ', ' + Math.round(s.coordinates.y) + ')' : '') + '</div>' +
              '<div class="block"><h3>Viewport State &amp; Spatial Overlay</h3>' + visualHtml + '</div>' +
              '<div class="block"><h3>Detected Findings</h3>' + findingsHtml + '</div>' +
              '<div class="block"><h3>Raycast Stack (elementsFromPoint)</h3>' + stackHtml + '</div>' +
              '<div class="block"><h3>Raw vs. Sanitized Diff</h3>' + diffHtml + '</div>' +
            '</div>' +
          '</div>';

        root.querySelectorAll('.step-btn').forEach(function (btn) {
          btn.addEventListener('click', function () {
            selected = Number(btn.getAttribute('data-idx') || 0);
            render();
          });
        });
      }

      render();
    })();
  </script>
</body>
</html>`;
}
