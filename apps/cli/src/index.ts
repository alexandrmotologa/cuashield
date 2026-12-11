#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { chromium } from 'playwright';
import {
  POLICY_PRESETS,
  type PolicyPresetName,
  type PolicyThresholds,
} from '@cuashield/dom-scanner';
import { protectBrowserAgent } from '@cuashield/playwright-guard';
import {
  toForensicJson,
  toHtmlAuditReport,
  toReplayBundleJson,
  toReplayHtmlReport,
  toSarifReport,
  type BatchAuditEntry,
  type ReplayStep,
} from '@cuashield/sanitizer';

interface CliArgs {
  command: 'scan' | 'audit' | 'help';
  target: string | null;
  urlsFile?: string;
  selector?: string;
  sarifPath?: string;
  jsonPath?: string;
  htmlPath?: string;
  replayPath?: string;
  replayJsonPath?: string;
  maskSelectors?: string[];
  preset?: PolicyPresetName;
  minContrast?: number;
  minOpacity?: number;
  maxDesync?: number;
  strictHitl?: boolean;
  quiet: boolean;
}

function parsePresetName(raw: string): PolicyPresetName {
  const upper = raw.toUpperCase();
  if (upper === 'STRICT' || upper === 'STRICT_BANKING') return 'STRICT_BANKING';
  if (upper === 'AUDIT' || upper === 'AUDIT_ONLY') return 'AUDIT_ONLY';
  return 'BALANCED_SAAS';
}

function parseArgs(argv: string[]): CliArgs {
  const args = argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    return { command: 'help', target: null, quiet: false };
  }

  const first = args[0];
  let command: CliArgs['command'] = 'scan';
  let idx = 0;

  if (first === 'scan' || first === 'audit') {
    command = first;
    idx = 1;
  }

  let target: string | null = null;
  const parsed: CliArgs = {
    command,
    target: null,
    quiet: false,
  };

  while (idx < args.length) {
    const token = args[idx];
    if (token === '--selector' && args[idx + 1]) {
      parsed.selector = args[++idx];
    } else if (token === '--urls' && args[idx + 1]) {
      parsed.urlsFile = args[++idx];
    } else if (token === '--sarif' && args[idx + 1]) {
      parsed.sarifPath = args[++idx];
    } else if (token === '--json' && args[idx + 1]) {
      parsed.jsonPath = args[++idx];
    } else if (token === '--html' && args[idx + 1]) {
      parsed.htmlPath = args[++idx];
    } else if (token === '--replay' && args[idx + 1]) {
      parsed.replayPath = args[++idx];
    } else if (token === '--replay-json' && args[idx + 1]) {
      parsed.replayJsonPath = args[++idx];
    } else if (token === '--mask' && args[idx + 1]) {
      parsed.maskSelectors = args[++idx]
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    } else if (token === '--preset' && args[idx + 1]) {
      parsed.preset = parsePresetName(args[++idx]);
    } else if (token === '--min-contrast' && args[idx + 1]) {
      parsed.minContrast = parseFloat(args[++idx]);
    } else if (token === '--min-opacity' && args[idx + 1]) {
      parsed.minOpacity = parseFloat(args[++idx]);
    } else if (token === '--max-desync' && args[idx + 1]) {
      parsed.maxDesync = parseFloat(args[++idx]);
    } else if (token === '--no-hitl') {
      parsed.strictHitl = false;
    } else if (token === '--quiet') {
      parsed.quiet = true;
    } else if (!token.startsWith('-') && !target) {
      target = token;
    }
    idx += 1;
  }

  parsed.target = target;
  return parsed;
}

function printHelp(): void {
  console.log(`cuashield — Pre-action multimodal DOM & clickjacking firewall CLI

Usage:
  cuashield scan <url-or-html-file> [options]
  cuashield audit --urls <targets.txt> --html report.html [options]

Options:
  --urls <file>          Text file with one URL or local HTML path per line
  --selector <css>       Root CSS selector to scan (default: body)
  --preset <name>        Policy preset: strict | balanced | audit
  --min-contrast <num>   W3C contrast threshold (default: 1.35)
  --min-opacity <num>    Cumulative opacity threshold (default: 0.08)
  --max-desync <num>     Max ARIA divergence threshold (default: 0.70)
  --no-hitl              Disable REQUIRE_HITL flagging on high-stakes actions
  --sarif <path>         Write SARIF v2.1.0 report to file
  --json <path>          Write forensic JSON report to file
  --html <path>          Write standalone HTML audit report to file
  --replay <path>        Write step-by-step HTML replay viewer with screenshots
  --replay-json <path>   Write step-by-step forensic replay JSON bundle
  --mask <selectors>     Comma-separated CSS selectors masked in replay screenshots
  --quiet                Print only summary verdict and counts
  -h, --help             Show this help message
`);
}

function resolveTargetUrl(target: string): string {
  if (/^https?:\/\//i.test(target) || /^file:\/\//i.test(target)) {
    return target;
  }
  const abs = resolve(target);
  if (!existsSync(abs)) {
    throw new Error(`Target file not found: ${abs}`);
  }
  return pathToFileURL(abs).href;
}

function collectTargets(opts: CliArgs): string[] {
  const targets: string[] = [];
  if (opts.target) {
    targets.push(resolveTargetUrl(opts.target));
  }
  if (opts.urlsFile) {
    const absList = resolve(opts.urlsFile);
    if (!existsSync(absList)) {
      throw new Error(`URLs file not found: ${absList}`);
    }
    const lines = readFileSync(absList, 'utf8')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith('#'));
    for (const line of lines) {
      targets.push(resolveTargetUrl(line));
    }
  }
  return targets;
}

async function main(): Promise<void> {
  const opts = parseArgs(process.argv);
  if (opts.command === 'help' || (!opts.target && !opts.urlsFile)) {
    printHelp();
    process.exit(opts.command === 'help' ? 0 : 1);
  }

  const targets = collectTargets(opts);
  if (targets.length === 0) {
    throw new Error('No targets provided.');
  }

  const basePreset = opts.preset ? POLICY_PRESETS[opts.preset] : POLICY_PRESETS.BALANCED_SAAS;
  const thresholds: Partial<PolicyThresholds> = { ...basePreset };
  if (opts.strictHitl !== undefined) thresholds.strictHitl = opts.strictHitl;
  if (opts.minContrast !== undefined && !Number.isNaN(opts.minContrast)) {
    thresholds.minContrastRatio = opts.minContrast;
  }
  if (opts.minOpacity !== undefined && !Number.isNaN(opts.minOpacity)) {
    thresholds.minEffectiveOpacity = opts.minOpacity;
  }
  if (opts.maxDesync !== undefined && !Number.isNaN(opts.maxDesync)) {
    thresholds.maxAriaDesync = opts.maxDesync;
  }

  const browser = await chromium.launch({ headless: true });
  const results: BatchAuditEntry[] = [];
  const replaySteps: ReplayStep[] = [];
  let maxExitCode = 0;

  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();

    for (const targetUrl of targets) {
      await page.goto(targetUrl, { waitUntil: 'networkidle', timeout: 30000 });
      const guard = protectBrowserAgent(page, {
        thresholds,
        rootSelector: opts.selector,
        sanitizeMode: 'strip',
        captureEvidence: Boolean(opts.replayPath || opts.replayJsonPath),
        maskSelectors: opts.maskSelectors,
      });

      const { scan, sanitized } = await guard.scan();
      results.push({ targetUri: targetUrl, scan, sanitized });
      for (const step of guard.getReplayTrace()) {
        replaySteps.push({ ...step, stepIndex: replaySteps.length + 1 });
      }

      if (scan.verdict === 'BLOCK_EXPLOIT') {
        maxExitCode = Math.max(maxExitCode, 2);
      } else if (scan.verdict === 'SANITIZE') {
        maxExitCode = Math.max(maxExitCode, 1);
      }

      if (!opts.quiet) {
        console.log(`cuashield scan target: ${targetUrl}`);
        console.log(
          `Verdict: ${scan.verdict} | Nodes: ${scan.scannedNodes} | Interactive: ${scan.interactiveNodes} | Findings: ${scan.findings.length} | Time: ${scan.scanTimeMs}ms`
        );
        if (scan.findings.length > 0) {
          for (const f of scan.findings) {
            console.log(
              `  - [${f.verdict}] ${f.category} (${f.severity}) @ ${f.selector}: ${f.reason}`
            );
          }
        }
        console.log(
          `Sanitizer summary: stripped=${sanitized.strippedCount}, sanitizedAria=${sanitized.sanitizedAriaCount}, blocked=${sanitized.blockedCount}, hitl=${sanitized.hitlCount}\n`
        );
      } else {
        console.log(`${targetUrl} -> ${scan.verdict} findings=${scan.findings.length} timeMs=${scan.scanTimeMs}`);
      }
    }

    if (opts.sarifPath) {
      const mergedSarif = toSarifReport(results[0].scan, results[0].targetUri);
      if (results.length > 1) {
        mergedSarif.runs = results.flatMap((entry) => toSarifReport(entry.scan, entry.targetUri).runs);
      }
      writeFileSync(resolve(opts.sarifPath), JSON.stringify(mergedSarif, null, 2), 'utf8');
    }

    if (opts.jsonPath) {
      if (results.length === 1) {
        const json = toForensicJson(results[0].scan, results[0].sanitized, results[0].targetUri);
        writeFileSync(resolve(opts.jsonPath), json, 'utf8');
      } else {
        const batchJson = JSON.stringify(
          results.map((r) => JSON.parse(toForensicJson(r.scan, r.sanitized, r.targetUri))),
          null,
          2
        );
        writeFileSync(resolve(opts.jsonPath), batchJson, 'utf8');
      }
    }

    if (opts.htmlPath) {
      const html = toHtmlAuditReport(results);
      writeFileSync(resolve(opts.htmlPath), html, 'utf8');
    }

    if (opts.replayPath) {
      writeFileSync(resolve(opts.replayPath), toReplayHtmlReport(replaySteps), 'utf8');
    }

    if (opts.replayJsonPath) {
      writeFileSync(resolve(opts.replayJsonPath), toReplayBundleJson(replaySteps), 'utf8');
    }

    process.exitCode = maxExitCode;
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error(`[cuashield] Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
