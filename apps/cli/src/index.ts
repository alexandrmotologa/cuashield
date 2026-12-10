#!/usr/bin/env node
import { writeFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { chromium } from 'playwright';
import type { PolicyThresholds } from '@cuashield/dom-scanner';
import { protectBrowserAgent } from '@cuashield/playwright-guard';
import { toForensicJson, toSarifReport } from '@cuashield/sanitizer';

interface CliArgs {
  command: 'scan' | 'audit' | 'help';
  target: string | null;
  selector?: string;
  sarifPath?: string;
  jsonPath?: string;
  minContrast?: number;
  minOpacity?: number;
  maxDesync?: number;
  strictHitl: boolean;
  quiet: boolean;
}

function parseArgs(argv: string[]): CliArgs {
  const args = argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    return { command: 'help', target: null, strictHitl: true, quiet: false };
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
    strictHitl: true,
    quiet: false,
  };

  while (idx < args.length) {
    const token = args[idx];
    if (token === '--selector' && args[idx + 1]) {
      parsed.selector = args[++idx];
    } else if (token === '--sarif' && args[idx + 1]) {
      parsed.sarifPath = args[++idx];
    } else if (token === '--json' && args[idx + 1]) {
      parsed.jsonPath = args[++idx];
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
  cuashield audit <url-or-html-file> --sarif report.sarif [options]

Options:
  --selector <css>       Root CSS selector to scan (default: body)
  --min-contrast <num>   W3C contrast threshold (default: 1.35)
  --min-opacity <num>    Cumulative opacity threshold (default: 0.08)
  --max-desync <num>     Max ARIA divergence threshold (default: 0.70)
  --no-hitl              Disable REQUIRE_HITL flagging on high-stakes actions
  --sarif <path>         Write SARIF v2.1.0 report to file
  --json <path>          Write forensic JSON report to file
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

async function main(): Promise<void> {
  const opts = parseArgs(process.argv);
  if (opts.command === 'help' || !opts.target) {
    printHelp();
    process.exit(opts.command === 'help' ? 0 : 1);
  }

  const targetUrl = resolveTargetUrl(opts.target);
  const thresholds: Partial<PolicyThresholds> = {
    strictHitl: opts.strictHitl,
  };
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
  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    await page.goto(targetUrl, { waitUntil: 'networkidle', timeout: 30000 });

    const guard = protectBrowserAgent(page, {
      thresholds,
      rootSelector: opts.selector,
      sanitizeMode: 'strip',
    });

    const { scan, sanitized } = await guard.scan();

    if (opts.sarifPath) {
      const sarif = toSarifReport(scan, targetUrl);
      writeFileSync(resolve(opts.sarifPath), JSON.stringify(sarif, null, 2), 'utf8');
    }

    if (opts.jsonPath) {
      const json = toForensicJson(scan, sanitized, targetUrl);
      writeFileSync(resolve(opts.jsonPath), json, 'utf8');
    }

    if (!opts.quiet) {
      console.log(`cuashield scan target: ${targetUrl}`);
      console.log(
        `Verdict: ${scan.verdict} | Nodes: ${scan.scannedNodes} | Interactive: ${scan.interactiveNodes} | Findings: ${scan.findings.length} | Time: ${scan.scanTimeMs}ms`
      );
      if (scan.findings.length > 0) {
        console.log('\nDetected threats:');
        for (const f of scan.findings) {
          console.log(
            `  - [${f.verdict}] ${f.category} (${f.severity}) @ ${f.selector}: ${f.reason}`
          );
        }
      }
      console.log(
        `\nSanitizer summary: stripped=${sanitized.strippedCount}, sanitizedAria=${sanitized.sanitizedAriaCount}, blocked=${sanitized.blockedCount}, hitl=${sanitized.hitlCount}`
      );
    } else {
      console.log(`${scan.verdict} findings=${scan.findings.length} timeMs=${scan.scanTimeMs}`);
    }

    if (scan.verdict === 'BLOCK_EXPLOIT') {
      process.exitCode = 2;
    } else if (scan.verdict === 'SANITIZE') {
      process.exitCode = 1;
    } else {
      process.exitCode = 0;
    }
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error(`[cuashield] Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
