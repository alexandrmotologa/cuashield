<p align="center">
  <img src="docs/images/logo.png?raw=true" alt="cuashield Sentinel Owl Logo" width="130" style="border-radius: 24px;" />
</p>

<h1 align="center">cuashield</h1>

<p align="center">
  Pre-action multimodal DOM, contrast, ARIA, and spatial raycasting firewall for Computer-Use and browser agents
</p>

<p align="center">
  <a href="https://github.com/alexandrmotologa/cuashield/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/alexandrmotologa/cuashield/ci.yml?branch=main&label=CI" alt="CI status" /></a>
  <img src="https://img.shields.io/badge/TypeScript-5.8-3178C6" alt="TypeScript 5.8" />
  <img src="https://img.shields.io/badge/Next.js-15-000000" alt="Next.js 15" />
  <img src="https://img.shields.io/badge/Playwright-Chromium-2EAD33" alt="Playwright Chromium" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10B981" alt="MIT License" /></a>
</p>

`cuashield` evaluates rendered pages inside the browser before an agent ingests an observation snapshot or executes `mouse.click(x, y)`. It pairs W3C optical contrast math, cumulative ancestor opacity checks, ARIA-vs-visible token divergence, Unicode steganography detection, and `elementsFromPoint` clickjacking raycasting into a zero-dependency scanner, a Playwright wrapper, a CLI auditor, and an interactive Next.js attack lab.

## Interactive demo

Enabling exploits in the simulated Meridian Treasury portal immediately draws spatial bounding boxes over invisible CSS injections, transparent clickjacking overlays, ARIA-spoofed buttons, and high-stakes financial controls while sanitizing the observation sent to the agent.

<p align="center">
  <img src="docs/images/cuashield_demo.gif?raw=true" alt="cuashield interactive attack and firewall demo" width="100%" />
</p>

## Why existing text firewalls miss browser exploits

Browser agents such as Claude Computer Use, OpenAI Operator, and Playwright-based agents read raw DOM and accessibility snapshots alongside viewport screenshots. Attackers can hide prompt injections in white-on-white CSS, `opacity: 0.01` wrappers, offscreen `-9999px` containers, Shadow DOM subtrees, or divergent `aria-label` strings that human eyes never notice. They can also place transparent `z-index` overlays or cross-origin iframes over benign buttons to hijack agent coordinates at click time.

`cuashield` inspects the computed DOM geometry and pointer-event stack directly in the target browser context.

## Core detection capabilities

- **W3C optical contrast math**: resolves effective ancestor background colors via Porter-Duff alpha compositing (including SVG `<text>` fills) and flags text with `CR < 1.35`.
- **Ancestor opacity, Shadow DOM, and layout clipping**: multiplies CSS `opacity` and `filter: opacity()` along light and open Shadow DOM ancestor chains (`alpha_eff < 0.08`) and flags sub-4px fonts, `transform: scale(0)`, `clip-path` collapses, and offscreen coordinates (`overlap = 0`).
- **Unicode steganography and CSS pseudo-elements**: strips zero-width, bidi override, and Unicode Tag characters, and inspects `::before` / `::after` `content` strings.
- **ARIA-vs-rendered text divergence**: computes Jaccard token divergence `D_desync(e)` between visible text and accessibility labels, blocking semantic spoofing when `D_desync > 0.70`.
- **Spatial clickjacking and blanket raycaster**: inspects `document.elementsFromPoint(x, y)` (and nested `shadowRoot` stacks) before every click to block transparent overlays (`opacity < 0.15`), multi-target blanket overlays, and cross-origin iframe traps.
- **CUA agent adapters, step replay, and HITL gate**: pauses high-stakes financial, OAuth, or account-deletion actions (`REQUIRE_HITL`), captures per-step viewport screenshots (with optional `maskSelectors` PII redaction) alongside overlaid bounding boxes, DOM diffs, and `elementsFromPoint` stacks for forensic replay (`exportReplayHtml()`), supports What-If threshold calibration and JSON bundle import in the web lab, and formats sanitized observations for Claude Computer Use and OpenAI Operator payloads.

## Screenshots

| Desktop Attack Lab & Diff (`1440x900`) | Raycast `elementsFromPoint` Stack |
| :---: | :---: |
| <img src="docs/images/desktop-attack-lab.png?raw=true" alt="Desktop attack lab with bounding boxes and diff view" width="100%" /> | <img src="docs/images/desktop-raycast-stack.png?raw=true" alt="Raycast elementsFromPoint stack inspection" width="100%" /> |

<details>
<summary>Mobile responsive layout (390x844)</summary>

<p align="center">
  <img src="docs/images/mobile-responsive.png?raw=true" alt="Mobile responsive view at 390x844" width="390" />
</p>

</details>

## Workspace layout

```text
cuashield/
├── packages/
│   ├── dom-scanner/        # Zero-dependency contrast, opacity, ARIA, and raycast probe
│   ├── sanitizer/          # Raw-vs-Sanitized diff, CUA adapters, HTML, SARIF & Replay viewers
│   └── playwright-guard/   # Drop-in protectBrowserAgent(page, policy) middleware
├── apps/
│   ├── cli/                # Headless Chromium URL and batch HTML auditor CLI
│   └── web/                # Interactive Next.js Attack & Defense Lab
├── docs/                   # Architecture, threat model, API reference, and media assets
└── tests/                  # Vitest unit specs and Playwright real-browser exploit suite
```

## Quick start

Requirements: Node.js 20+ and npm 10+.

```bash
npm install
npm run build
npm test
```

Run the Playwright browser exploit suite (also builds and tests the interactive lab):

```bash
npx playwright install chromium
npm run test:e2e
```

Start the interactive attack lab locally:

```bash
npm run dev
```

## Playwright usage

```ts
import { chromium } from 'playwright';
import { protectBrowserAgent } from '@cuashield/playwright-guard';

const browser = await chromium.launch();
const page = await browser.newPage();
await page.goto('https://example.com');

const safePage = protectBrowserAgent(page, {
  sanitizeMode: 'strip',
  maskSelectors: ['.account-balance', 'input[type="password"]'],
  onHitlConfirm: async (raycast) => {
    console.log('Confirm high-stakes action:', raycast.matchedHighStakesVerb);
    return false;
  },
});

const observation = await safePage.observe();
console.log(observation.sanitizedSnapshotText);

// Runs live elementsFromPoint raycasting before dispatching page.mouse.click
await safePage.clickTarget('#export-csv-button');

// Export per-step screenshots, overlaid bounding boxes, and raycast traces
const replayHtml = safePage.exportReplayHtml();
```

## CLI usage

```bash
npx cuashield scan https://example.com --preset strict --sarif cuashield.sarif --json forensic.json --html audit.html --replay replay.html --mask ".account-balance"
npx cuashield audit --urls targets.txt --html batch-audit.html --replay batch-replay.html
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [API reference](docs/API.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

MIT
