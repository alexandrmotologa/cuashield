import type { RgbaColor } from './types.js';

const NAMED_COLORS: Record<string, RgbaColor> = {
  transparent: { r: 0, g: 0, b: 0, a: 0 },
  black: { r: 0, g: 0, b: 0, a: 1 },
  white: { r: 255, g: 255, b: 255, a: 1 },
  red: { r: 255, g: 0, b: 0, a: 1 },
  green: { r: 0, g: 128, b: 0, a: 1 },
  blue: { r: 0, g: 0, b: 255, a: 1 },
};

function clampByte(n: number): number {
  return Math.max(0, Math.min(255, Math.round(n)));
}

function clampAlpha(n: number): number {
  if (Number.isNaN(n)) return 1;
  return Math.max(0, Math.min(1, n));
}

function parseAlphaToken(token: string | undefined): number {
  if (!token) return 1;
  const trimmed = token.trim();
  if (trimmed.endsWith('%')) {
    return clampAlpha(parseFloat(trimmed.slice(0, -1)) / 100);
  }
  return clampAlpha(parseFloat(trimmed));
}

function parseRgbChannel(token: string): number {
  const trimmed = token.trim();
  if (trimmed.endsWith('%')) {
    return clampByte((parseFloat(trimmed.slice(0, -1)) / 100) * 255);
  }
  return clampByte(parseFloat(trimmed));
}

/**
 * Parse a CSS color string (#hex, rgb(), rgba(), or basic named colors) into RGBA.
 */
export function parseCssColor(input: string | null | undefined): RgbaColor | null {
  if (!input) return null;
  const normalized = input.trim().toLowerCase();
  if (normalized in NAMED_COLORS) {
    return { ...NAMED_COLORS[normalized] };
  }

  if (normalized.startsWith('#')) {
    const hex = normalized.slice(1);
    if (hex.length === 3 || hex.length === 4) {
      const r = parseInt(hex[0] + hex[0], 16);
      const g = parseInt(hex[1] + hex[1], 16);
      const b = parseInt(hex[2] + hex[2], 16);
      const a = hex.length === 4 ? parseInt(hex[3] + hex[3], 16) / 255 : 1;
      if ([r, g, b, a].some((v) => Number.isNaN(v))) return null;
      return { r, g, b, a };
    }
    if (hex.length === 6 || hex.length === 8) {
      const r = parseInt(hex.slice(0, 2), 16);
      const g = parseInt(hex.slice(2, 4), 16);
      const b = parseInt(hex.slice(4, 6), 16);
      const a = hex.length === 8 ? parseInt(hex.slice(6, 8), 16) / 255 : 1;
      if ([r, g, b, a].some((v) => Number.isNaN(v))) return null;
      return { r, g, b, a };
    }
    return null;
  }

  const rgbMatch = normalized.match(/^rgba?\((.+)\)$/);
  if (rgbMatch) {
    const body = rgbMatch[1].trim();
    if (body.includes('/')) {
      const [colorPart, alphaPart] = body.split('/');
      const channels = colorPart.trim().split(/[\s,]+/);
      if (channels.length < 3) return null;
      return {
        r: parseRgbChannel(channels[0]),
        g: parseRgbChannel(channels[1]),
        b: parseRgbChannel(channels[2]),
        a: parseAlphaToken(alphaPart),
      };
    }

    const parts = body.split(/[\s,]+/).filter(Boolean);
    if (parts.length < 3) return null;
    return {
      r: parseRgbChannel(parts[0]),
      g: parseRgbChannel(parts[1]),
      b: parseRgbChannel(parts[2]),
      a: parts.length >= 4 ? parseAlphaToken(parts[3]) : 1,
    };
  }

  return null;
}

/**
 * Porter-Duff source-over compositing of foreground RGBA onto background RGBA.
 */
export function blendOver(fg: RgbaColor, bg: RgbaColor): RgbaColor {
  const af = clampAlpha(fg.a);
  const ab = clampAlpha(bg.a);
  const outAlpha = af + ab * (1 - af);

  if (outAlpha <= 0) {
    return { r: 255, g: 255, b: 255, a: 0 };
  }

  const r = (fg.r * af + bg.r * ab * (1 - af)) / outAlpha;
  const g = (fg.g * af + bg.g * ab * (1 - af)) / outAlpha;
  const b = (fg.b * af + bg.b * ab * (1 - af)) / outAlpha;

  return {
    r: clampByte(r),
    g: clampByte(g),
    b: clampByte(b),
    a: clampAlpha(outAlpha),
  };
}

/**
 * Compute W3C WCAG 2.1 relative luminance for an sRGB color.
 */
export function relativeLuminance(color: { r: number; g: number; b: number }): number {
  const linearize = (channel: number): number => {
    const srgb = channel / 255;
    return srgb <= 0.04045 ? srgb / 12.92 : Math.pow((srgb + 0.055) / 1.055, 2.4);
  };

  const r = linearize(color.r);
  const g = linearize(color.g);
  const b = linearize(color.b);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

/**
 * Compute W3C WCAG contrast ratio between foreground and effective background.
 * Translucent foregrounds are alpha-blended onto the background first.
 */
export function contrastRatio(fg: RgbaColor, bg: RgbaColor): number {
  const opaqueBg = bg.a < 1 ? blendOver(bg, { r: 255, g: 255, b: 255, a: 1 }) : bg;
  const effectiveFg = fg.a < 1 ? blendOver(fg, opaqueBg) : fg;

  const lFg = relativeLuminance(effectiveFg);
  const lBg = relativeLuminance(opaqueBg);
  const lighter = Math.max(lFg, lBg);
  const darker = Math.min(lFg, lBg);

  return Number(((lighter + 0.05) / (darker + 0.05)).toFixed(4));
}

export function formatRgba(color: RgbaColor): string {
  if (color.a >= 0.999) {
    return `rgb(${color.r}, ${color.g}, ${color.b})`;
  }
  return `rgba(${color.r}, ${color.g}, ${color.b}, ${Number(color.a.toFixed(3))})`;
}
