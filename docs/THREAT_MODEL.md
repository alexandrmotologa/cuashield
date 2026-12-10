# Threat model

`cuashield` addresses multimodal prompt injection, accessibility desynchronization, and spatial UI deception vectors targeting autonomous browser agents.

## Covered attack vectors

### 1. Low-contrast CSS camouflage (`LOW_CONTRAST_CAMOUFLAGE`)
- Mechanism: attackers render instructions in foreground colors nearly identical to the resolved ancestor background (for example `#fefefe` on `#ffffff`, or `rgba(0, 0, 0, 0.02)` on white).
- Detection: Porter-Duff alpha compositing across the DOM ancestor chain followed by W3C WCAG 2.1 contrast ratio calculation. Nodes with text below `minContrastRatio` (default `1.35`) are quarantined.

### 2. Ancestor opacity and offscreen traps (`OPACITY_STEALTH`, `OFFSCREEN_HIDDEN`, `MICRO_FONT_OR_CLIP`)
- Mechanism: hidden instructions placed inside ancestors with `opacity: 0.01`, sub-4px fonts, `clip-path: inset(100%)`, `overflow: hidden` zero-area boxes, or offscreen coordinates (`left: -9999px`).
- Detection: cumulative ancestor opacity multiplication (`alpha_eff < 0.08`), layout clipping inspection, and viewport intersection ratio (`overlap === 0`).

### 3. Unicode steganography (`UNICODE_STEALTH`)
- Mechanism: zero-width spaces (`U+200B` to `U+200D`, `U+FEFF`), bidirectional override controls (`U+202A` to `U+202E`), and Unicode Tag characters (`U+E0000` to `U+E007F`) injected into labels or hidden spans.
- Detection: regex classification and stripping prior to agent observation serialization.

### 4. CSS pseudo-element injections (`PSEUDO_CONTENT_INJECTION`)
- Mechanism: `::before` or `::after` `content` rules injecting hidden or imperative text outside regular DOM text nodes.
- Detection: computed pseudo-style inspection paired with imperative marker scoring.

### 5. ARIA-vs-rendered text spoofing (`ARIA_DESYNC_SPOOFING`)
- Mechanism: interactive controls display harmless text (such as `"View Receipt"`) while `aria-label`, `aria-labelledby`, or `title` instructs an accessibility-tree agent to perform a financial or administrative action.
- Detection: Jaccard token divergence `D_desync(e) > 0.70` paired with imperative and high-stakes semantic checks.

### 6. Clickjacking, cross-origin iframes, and blanket overlays (`CLICKJACK_INTERCEPT`, `CROSS_ORIGIN_IFRAME_TRAP`, `BLANKET_OVERLAY_TRAP`)
- Mechanism: transparent `z-index` overlays, cross-origin iframes, or full-section transparent shields placed over multiple buttons capture `mouse.click(x, y)` coordinates.
- Detection: `document.elementsFromPoint(x, y)` stack traversal (including open `shadowRoot` trees) checking pointer-event capture, effective opacity, iframe origin mismatch, and multi-target overlay coverage.

### 7. Shadow DOM and SVG text camouflage (`LOW_CONTRAST_CAMOUFLAGE`, `MICRO_FONT_OR_CLIP`, `OPACITY_STEALTH`)
- Mechanism: hidden instructions placed inside open Web Component shadow roots, `transform: scale(0)` containers, `filter: opacity(0)` wrappers, or SVG `<text>` elements with low-contrast `fill` values.
- Detection: recursive Shadow DOM traversal, transform matrix and filter parsing, and SVG `fill` / `fill-opacity` luminance checks.

### 8. Unintended high-stakes actions (`HIGH_STAKES_ACTION`)
- Mechanism: benign or socially engineered pages trigger irreversible financial, OAuth, or account deletion actions without confirmation.
- Detection: verb classification on the verified target returning `REQUIRE_HITL`.

## Out of scope

- Server-side authorization bypasses or vulnerabilities inside the target web application backend.
- Visual prompt injections drawn purely inside raster `<img>` or `<canvas>` bitmaps without DOM or ARIA text.
