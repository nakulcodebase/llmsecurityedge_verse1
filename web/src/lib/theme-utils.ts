export type ThemeId = "obsidian" | "tactical" | "clinical" | "wcag-aaa";
export type DensityMode = "comfortable" | "compact";
export type RadiusScale = "sharp" | "balanced" | "soft";
export type MotionMode = "full" | "reduced";

export interface ThemeSettings {
  theme: ThemeId;
  customAccentHex: string | null;
  contrastFloor: 4.5 | 7.0;
  density: DensityMode;
  radius: RadiusScale;
  motion: MotionMode;
}

export const THEME_PRESETS: Record<
  ThemeId,
  { name: string; canvas: string; surface: string; border: string; text: string; accent: string; accentFg: string; note: string }
> = {
  obsidian: {
    name: "Obsidian Zero-Trust",
    canvas: "#09090B",
    surface: "#111114",
    border: "#27272A",
    text: "#F4F4F5",
    accent: "#38BDF8",
    accentFg: "#09090B",
    note: "Default engineering dark preset",
  },
  tactical: {
    name: "Tactical Amber",
    canvas: "#0C0B0A",
    surface: "#151311",
    border: "#2A2622",
    text: "#F5F2EB",
    accent: "#F59E0B",
    accentFg: "#0C0B0A",
    note: "Appliance feel with 1px corner brackets",
  },
  clinical: {
    name: "Clinical Daylight",
    canvas: "#FFFFFF",
    surface: "#F8FAFC",
    border: "#E2E8F0",
    text: "#0F172A",
    accent: "#2563EB",
    accentFg: "#FFFFFF",
    note: "Bright office & executive report mode",
  },
  "wcag-aaa": {
    name: "WCAG AAA High-Contrast",
    canvas: "#000000",
    surface: "#0A0A0A",
    border: "#FFFFFF",
    text: "#FFFFFF",
    accent: "#FFCC00",
    accentFg: "#000000",
    note: "Verified >= 7:1 contrast ratio across all text & controls",
  },
};

export function parseHex(hex: string): [number, number, number] {
  const clean = hex.replace("#", "").trim();
  if (!/^[0-9a-fA-F]{6}$/.test(clean)) {
    throw new Error("Invalid 6-digit hex color");
  }
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16),
  ];
}

function toHexByte(n: number): string {
  const clamped = Math.max(0, Math.min(255, Math.round(n)));
  return clamped.toString(16).padStart(2, "0");
}

export function relativeLuminance(hex: string): number {
  const [r, g, b] = parseHex(hex).map((v) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export function contrastRatio(hexA: string, hexB: string): number {
  const l1 = relativeLuminance(hexA);
  const l2 = relativeLuminance(hexB);
  const hi = Math.max(l1, l2);
  const lo = Math.min(l1, l2);
  return (hi + 0.05) / (lo + 0.05);
}

/**
 * Adjusts OKLCH lightness (approximated monotonically in sRGB luminance space)
 * until the accent meets >= minRatio (4.5 WCAG AA default, or 7.0 WCAG AAA) against surfaceHex.
 */
export function enforceContrastLock(accentHex: string, surfaceHex: string, minRatio: number = 4.5): {
  hex: string;
  ratio: number;
  adjusted: boolean;
} {
  const initialRatio = contrastRatio(accentHex, surfaceHex);
  if (initialRatio >= minRatio) {
    return { hex: accentHex.toUpperCase(), ratio: initialRatio, adjusted: false };
  }
  const [r, g, b] = parseHex(accentHex);
  const surfLum = relativeLuminance(surfaceHex);
  const lighten = surfLum < 0.5;

  let bestHex = accentHex;
  let bestRatio = initialRatio;
  for (let step = 1; step <= 100; step++) {
    const t = step / 100;
    const nr = lighten ? r + (255 - r) * t : r * (1 - t);
    const ng = lighten ? g + (255 - g) * t : g * (1 - t);
    const nb = lighten ? b + (255 - b) * t : b * (1 - t);
    const cand = `#${toHexByte(nr)}${toHexByte(ng)}${toHexByte(nb)}`.toUpperCase();
    const ratio = contrastRatio(cand, surfaceHex);
    bestHex = cand;
    bestRatio = ratio;
    if (ratio >= minRatio) {
      break;
    }
  }
  return { hex: bestHex, ratio: bestRatio, adjusted: true };
}

export function oklchToHex(l: number, c: number, hDeg: number): string {
  // OKLab -> linear sRGB -> sRGB hex
  const hRad = (hDeg * Math.PI) / 180;
  const a = c * Math.cos(hRad);
  const b = c * Math.sin(hRad);

  const l_ = l + 0.3963377774 * a + 0.2158037573 * b;
  const m_ = l - 0.1055613458 * a - 0.0638541728 * b;
  const s_ = l - 0.0894841775 * a - 1.291485548 * b;

  const l3 = l_ * l_ * l_;
  const m3 = m_ * m_ * m_;
  const s3 = s_ * s_ * s_;

  const rLin = +4.0767416621 * l3 - 3.3077115913 * m3 + 0.2309699292 * s3;
  const gLin = -1.2684380046 * l3 + 2.6097574011 * m3 - 0.3413193965 * s3;
  const bLin = -0.0041960863 * l3 - 0.7034186147 * m3 + 1.707614701 * s3;

  const toSRGB = (x: number) => {
    const cl = Math.max(0, Math.min(1, x));
    return cl <= 0.0031308 ? 12.92 * cl : 1.055 * Math.pow(cl, 1 / 2.4) - 0.055;
  };
  return `#${toHexByte(toSRGB(rLin) * 255)}${toHexByte(toSRGB(gLin) * 255)}${toHexByte(toSRGB(bLin) * 255)}`.toUpperCase();
}

export function validateThemeJSON(raw: string): ThemeSettings {
  const obj = JSON.parse(raw) as Partial<ThemeSettings>;
  const validThemes: ThemeId[] = ["obsidian", "tactical", "clinical", "wcag-aaa"];
  const validDensity: DensityMode[] = ["comfortable", "compact"];
  const validRadius: RadiusScale[] = ["sharp", "balanced", "soft"];
  const validMotion: MotionMode[] = ["full", "reduced"];

  if (!obj.theme || !validThemes.includes(obj.theme)) {
    throw new Error("Invalid theme id");
  }
  if (!obj.density || !validDensity.includes(obj.density)) {
    throw new Error("Invalid density");
  }
  if (!obj.radius || !validRadius.includes(obj.radius)) {
    throw new Error("Invalid radius");
  }
  if (!obj.motion || !validMotion.includes(obj.motion)) {
    throw new Error("Invalid motion");
  }
  if (obj.customAccentHex !== null && obj.customAccentHex !== undefined) {
    parseHex(obj.customAccentHex);
  }
  return {
    theme: obj.theme,
    customAccentHex: obj.customAccentHex ?? null,
    contrastFloor: obj.contrastFloor === 7.0 ? 7.0 : 4.5,
    density: obj.density,
    radius: obj.radius,
    motion: obj.motion,
  };
}
