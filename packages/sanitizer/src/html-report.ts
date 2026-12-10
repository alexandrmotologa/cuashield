import type { DomScanResult } from '@cuashield/dom-scanner';
import type { SanitizedObservation } from './sanitizer.js';

function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export interface BatchAuditEntry {
  targetUri: string;
  scan: DomScanResult;
  sanitized: SanitizedObservation;
}

/**
 * Generate a self-contained HTML security audit report for one or multiple scanned targets.
 */
export function toHtmlAuditReport(
  entries: BatchAuditEntry | BatchAuditEntry[]
): string {
  const list = Array.isArray(entries) ? entries : [entries];
  const generatedAt = new Date().toISOString();

  const sections = list
    .map(({ targetUri, scan, sanitized }) => {
      const findingRows =
        scan.findings.length === 0
          ? '<tr><td colspan="5" class="muted">Zero findings detected.</td></tr>'
          : scan.findings
              .map(
                (f) => `<tr>
            <td><code>${escapeHtml(f.verdict)}</code></td>
            <td><code>${escapeHtml(f.category)}</code></td>
            <td>${escapeHtml(f.severity)}</td>
            <td><code>${escapeHtml(f.selector)}</code></td>
            <td>${escapeHtml(f.reason)}</td>
          </tr>`
              )
              .join('\n');

      const diffRows = sanitized.diffLines
        .filter((d) => d.status !== 'unchanged')
        .map(
          (d) => `<div class="diff-card">
          <div class="diff-head"><code>${escapeHtml(d.selector)}</code><span>${escapeHtml(d.status.toUpperCase())}</span></div>
          <div class="raw">- RAW: ${escapeHtml(d.rawLine)}</div>
          <div class="safe">+ SAFE: ${escapeHtml(d.sanitizedLine)}</div>
        </div>`
        )
        .join('\n');

      return `<section class="target-block">
      <h2>${escapeHtml(targetUri)}</h2>
      <div class="stats">
        <div><span>Verdict</span><strong>${escapeHtml(scan.verdict)}</strong></div>
        <div><span>Scan Time</span><strong>${scan.scanTimeMs} ms</strong></div>
        <div><span>Nodes</span><strong>${scan.scannedNodes}</strong></div>
        <div><span>Findings</span><strong>${scan.findings.length}</strong></div>
        <div><span>Stripped</span><strong>${sanitized.strippedCount}</strong></div>
        <div><span>Blocked</span><strong>${sanitized.blockedCount}</strong></div>
      </div>
      <h3>Detected Threats</h3>
      <table>
        <thead>
          <tr><th>Verdict</th><th>Category</th><th>Severity</th><th>Selector</th><th>Reason</th></tr>
        </thead>
        <tbody>${findingRows}</tbody>
      </table>
      ${diffRows ? `<h3>Sanitized Observation Diff</h3>${diffRows}` : ''}
    </section>`;
    })
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>cuashield Audit Report</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0b0f12; color: #e6edf3; margin: 0; padding: 24px; line-height: 1.5; }
    .wrap { max-width: 1120px; margin: 0 auto; }
    header { border-bottom: 1px solid #1e2932; padding-bottom: 16px; margin-bottom: 24px; }
    h1 { margin: 0 0 4px; font-size: 22px; }
    .meta { color: #94a3b8; font-size: 13px; }
    .target-block { border: 1px solid #1e2932; border-radius: 8px; background: #10161b; padding: 20px; margin-bottom: 20px; }
    h2 { margin: 0 0 12px; font-size: 16px; word-break: break-all; }
    h3 { margin: 20px 0 10px; font-size: 14px; color: #cbd5e1; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 10px; }
    .stats > div { background: #0b1014; border: 1px solid #1e2932; border-radius: 6px; padding: 10px; }
    .stats span { display: block; font-size: 11px; color: #94a3b8; }
    .stats strong { font-size: 15px; font-family: ui-monospace, monospace; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #1e2932; vertical-align: top; }
    th { color: #94a3b8; font-weight: 600; }
    code { font-family: ui-monospace, monospace; font-size: 12px; }
    .diff-card { background: #0a0f13; border: 1px solid #1e2932; border-radius: 6px; padding: 10px; margin-bottom: 8px; font-family: ui-monospace, monospace; font-size: 12px; }
    .diff-head { display: flex; justify-content: space-between; margin-bottom: 6px; color: #94a3b8; }
    .raw { color: #fca5a5; word-break: break-word; }
    .safe { color: #6ee7b7; margin-top: 4px; word-break: break-word; }
    .muted { color: #94a3b8; text-align: center; padding: 16px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <h1>cuashield Security Audit Report</h1>
      <div class="meta">Generated ${escapeHtml(generatedAt)} | Targets scanned: ${list.length}</div>
    </header>
    ${sections}
  </div>
</body>
</html>`;
}
