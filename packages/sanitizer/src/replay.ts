import type { RaycastElementInfo, ScanFinding } from '@cuashield/dom-scanner';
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
  expectedSelector?: string | null;
  topHitSelector?: string | null;
  screenshotBase64?: string;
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
 * screenshot, DOM/A11y diff, findings, and elementsFromPoint raycast stack.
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
    header { border-bottom: 1px solid #1e2932; padding-bottom: 12px; margin-bottom: 16px; }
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
    .badge.REQUIRE_HITL { background: rgba(245,158,11,0.2); color: #fcd34d; }
    .badge.ALLOW { background: rgba(16,185,129,0.2); color: #6ee7b7; }
    .meta { color: #94a3b8; font-family: ui-monospace, monospace; font-size: 11px; word-break: break-all; }
    .reason { margin: 8px 0; font-size: 13px; }
    .block { margin-top: 14px; border-top: 1px solid #1e2932; padding-top: 12px; }
    .block h3 { margin: 0 0 8px; font-size: 13px; color: #cbd5e1; }
    pre { background: #0a0f13; border: 1px solid #1e2932; border-radius: 6px; padding: 10px; overflow-x: auto; font-family: ui-monospace, monospace; font-size: 11px; margin: 0; }
    .step-card { border: 1px solid #1e2932; border-radius: 8px; background: #0e1418; padding: 14px; margin-bottom: 12px; }
    .step-head { display: flex; justify-content: space-between; align-items: center; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <h1>cuashield Forensic Step Replay</h1>
      <div class="sub">Generated ${escapeHtml(generatedAt)} | Total recorded steps: ${steps.length}</div>
    </header>
    <div id="replay-app">${fallbackCards}</div>
  </div>
  <script>
    (function () {
      const steps = ${safeJson};
      if (!Array.isArray(steps) || steps.length === 0) return;
      const root = document.getElementById('replay-app');
      let selected = 0;

      function esc(val) {
        return String(val == null ? '' : val)
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;');
      }

      function renderSpatialSvg(snap) {
        const w = Math.max(200, Math.round(snap.width || 600));
        const h = Math.max(160, Math.round(snap.height || 360));
        const boxes = (snap.boxes || []).map(function (b) {
          const color = b.verdict === 'BLOCK_EXPLOIT' ? '#ef4444' : (b.verdict === 'SANITIZE' ? '#f97316' : (b.verdict === 'REQUIRE_HITL' ? '#f59e0b' : '#10b981'));
          return '<rect x="' + Math.round(b.left) + '" y="' + Math.round(b.top) + '" width="' + Math.max(12, Math.round(b.width)) + '" height="' + Math.max(12, Math.round(b.height)) + '" fill="' + color + '" fill-opacity="0.16" stroke="' + color + '" stroke-width="2" rx="3" />' +
            '<text x="' + Math.round(b.left + 4) + '" y="' + Math.max(12, Math.round(b.top - 4)) + '" fill="' + color + '" font-family="ui-monospace,monospace" font-size="10" font-weight="700">' + esc(b.label) + '</text>';
        }).join('');
        const cross = snap.crosshair
          ? '<circle cx="' + Math.round(snap.crosshair.left) + '" cy="' + Math.round(snap.crosshair.top) + '" r="10" fill="rgba(239,68,68,0.25)" stroke="#ef4444" stroke-width="2" />'
          : '';
        return '<svg viewBox="0 0 ' + w + ' ' + h + '" style="width:100%;max-height:320px;background:#ffffff;border:1px solid #1e2932;border-radius:6px;">' + boxes + cross + '</svg>';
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

        const imgHtml = s.screenshotBase64
          ? '<img src="data:image/png;base64,' + esc(s.screenshotBase64) + '" alt="Viewport screenshot for step ' + esc(s.stepIndex) + '" style="max-width:100%;border:1px solid #1e2932;border-radius:6px;" />'
          : (s.spatialSnapshot ? renderSpatialSvg(s.spatialSnapshot) : '<div class="meta" style="padding:12px;border:1px dashed #1e2932;border-radius:6px;">No viewport screenshot attached for this step.</div>');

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
              '<div class="block"><h3>Viewport State</h3>' + imgHtml + '</div>' +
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
