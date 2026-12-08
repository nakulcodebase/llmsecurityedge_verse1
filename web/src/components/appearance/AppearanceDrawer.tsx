"use client";

import { useEffect, useRef, useState } from "react";
import { Download, Palette, Upload, X } from "lucide-react";
import {
  THEME_PRESETS,
  ThemeId,
  ThemeSettings,
  enforceContrastLock,
  oklchToHex,
  validateThemeJSON,
} from "@/lib/theme-utils";

interface Props {
  open: boolean;
  onClose: () => void;
  settings: ThemeSettings;
  onChange: (next: ThemeSettings) => void;
}

export function AppearanceDrawer({ open, onClose, settings, onChange }: Props) {
  const closeBtnRef = useRef<HTMLButtonElement>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const [hue, setHue] = useState(198);
  const [chroma, setChroma] = useState(0.16);
  const [lightness, setLightness] = useState(0.72);
  const [importError, setImportError] = useState("");
  const [importDraft, setImportDraft] = useState("");

  useEffect(() => {
    if (open) {
      previousFocusRef.current = document.activeElement as HTMLElement | null;
      setTimeout(() => closeBtnRef.current?.focus(), 10);
    } else if (previousFocusRef.current) {
      previousFocusRef.current.focus();
      previousFocusRef.current = null;
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  const surfaceHex = THEME_PRESETS[settings.theme].surface;
  const rawOKLCHHex = oklchToHex(lightness, chroma, hue);
  const locked = enforceContrastLock(rawOKLCHHex, surfaceHex, settings.contrastFloor);

  const exportTheme = () => {
    const blob = new Blob([JSON.stringify(settings, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `llmsecurityedge-theme-${settings.theme}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleImport = () => {
    try {
      const parsed = validateThemeJSON(importDraft);
      setImportError("");
      onChange(parsed);
    } catch (err) {
      setImportError(err instanceof Error ? err.message : "Invalid theme JSON");
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/60"
      role="dialog"
      aria-modal="true"
      aria-labelledby="appearance-title"
    >
      <div
        className="w-full max-w-[500px] h-full overflow-y-auto p-6 border-l shadow-2xl"
        style={{ backgroundColor: "var(--fw-surface)", borderColor: "var(--fw-border)", color: "var(--fw-text)" }}
      >
        <div className="flex items-center justify-between pb-4 border-b" style={{ borderColor: "var(--fw-border)" }}>
          <div className="flex items-center gap-2">
            <Palette className="w-5 h-5" style={{ color: "var(--fw-accent)" }} aria-hidden="true" />
            <h2 id="appearance-title" className="text-lg font-semibold font-heading">
              Appearance Studio
            </h2>
          </div>
          <button
            ref={closeBtnRef}
            onClick={onClose}
            aria-label="Close Appearance Studio"
            className="p-2 rounded border fw-focus-ring"
            style={{ borderColor: "var(--fw-border)" }}
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="mt-5 space-y-6">
          <section aria-label="Built-in Theme Presets">
            <h3 className="text-xs font-semibold uppercase tracking-wider mb-2" style={{ color: "var(--fw-text-muted)" }}>
              Theme Presets
            </h3>
            <div className="grid grid-cols-1 gap-2">
              {(Object.keys(THEME_PRESETS) as ThemeId[]).map((id) => {
                const p = THEME_PRESETS[id];
                const active = settings.theme === id;
                return (
                  <button
                    key={id}
                    onClick={() => onChange({ ...settings, theme: id, customAccentHex: null })}
                    className="flex items-center justify-between p-3 text-left border fw-focus-ring transition-colors"
                    style={{
                      borderColor: active ? "var(--fw-accent)" : "var(--fw-border)",
                      borderRadius: "var(--fw-radius)",
                      backgroundColor: active ? "var(--fw-surface-elevated)" : "transparent",
                    }}
                  >
                    <div>
                      <div className="font-medium text-sm">{p.name}</div>
                      <div className="text-xs" style={{ color: "var(--fw-text-muted)" }}>
                        {p.note}
                      </div>
                    </div>
                    <span className="w-5 h-5 rounded-full border" style={{ backgroundColor: p.accent, borderColor: p.border }} />
                  </button>
                );
              })}
            </div>
          </section>

          <section aria-label="OKLCH Accent Picker with Contrast Lock">
            <div className="flex items-center justify-between mb-2">
              <h3 className="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--fw-text-muted)" }}>
                OKLCH Accent Picker
              </h3>
              <span className="text-xs font-mono-num px-2 py-0.5 rounded border" style={{ borderColor: "var(--fw-border)" }}>
                Contrast Lock: {settings.contrastFloor === 7.0 ? "WCAG AAA (>=7.0:1)" : "WCAG AA (>=4.5:1)"}
              </span>
            </div>
            <div className="p-3 border space-y-3" style={{ borderColor: "var(--fw-border)", borderRadius: "var(--fw-radius)" }}>
              <label className="block text-xs">
                Hue ({hue}°)
                <input
                  type="range"
                  min={0}
                  max={360}
                  value={hue}
                  onChange={(e) => setHue(Number(e.target.value))}
                  className="w-full"
                />
              </label>
              <label className="block text-xs">
                Chroma ({chroma.toFixed(2)})
                <input
                  type="range"
                  min={0.02}
                  max={0.28}
                  step={0.01}
                  value={chroma}
                  onChange={(e) => setChroma(Number(e.target.value))}
                  className="w-full"
                />
              </label>
              <label className="block text-xs">
                Lightness ({lightness.toFixed(2)})
                <input
                  type="range"
                  min={0.2}
                  max={0.95}
                  step={0.01}
                  value={lightness}
                  onChange={(e) => setLightness(Number(e.target.value))}
                  className="w-full"
                />
              </label>
              <div className="flex items-center justify-between text-xs font-mono-num">
                <span>
                  Locked Hex: <strong>{locked.hex}</strong> ({locked.ratio.toFixed(2)}:1)
                </span>
                <button
                  onClick={() => onChange({ ...settings, customAccentHex: locked.hex })}
                  className="px-3 py-1.5 font-semibold fw-focus-ring"
                  style={{ backgroundColor: locked.hex, color: surfaceHex, borderRadius: "var(--fw-radius)" }}
                >
                  Apply Locked Accent
                </button>
              </div>
              <div className="flex gap-2 text-xs">
                <button
                  onClick={() => onChange({ ...settings, contrastFloor: 4.5 })}
                  className="px-2 py-1 border fw-focus-ring"
                  style={{ borderColor: settings.contrastFloor === 4.5 ? "var(--fw-accent)" : "var(--fw-border)" }}
                >
                  Lock AA (4.5:1)
                </button>
                <button
                  onClick={() => onChange({ ...settings, contrastFloor: 7.0 })}
                  className="px-2 py-1 border fw-focus-ring"
                  style={{ borderColor: settings.contrastFloor === 7.0 ? "var(--fw-accent)" : "var(--fw-border)" }}
                >
                  Lock AAA (7.0:1)
                </button>
              </div>
            </div>
          </section>

          <section className="grid grid-cols-2 gap-4">
            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wider mb-2" style={{ color: "var(--fw-text-muted)" }}>
                Density
              </h3>
              <div className="flex gap-2">
                {(["comfortable", "compact"] as const).map((d) => (
                  <button
                    key={d}
                    onClick={() => onChange({ ...settings, density: d })}
                    className="px-3 py-1.5 text-xs border fw-focus-ring"
                    style={{
                      borderColor: settings.density === d ? "var(--fw-accent)" : "var(--fw-border)",
                      borderRadius: "var(--fw-radius)",
                    }}
                  >
                    {d === "comfortable" ? "44px" : "32px SOC"}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wider mb-2" style={{ color: "var(--fw-text-muted)" }}>
                Border Radius
              </h3>
              <div className="flex gap-2">
                {(["sharp", "balanced", "soft"] as const).map((r) => (
                  <button
                    key={r}
                    onClick={() => onChange({ ...settings, radius: r })}
                    className="px-2.5 py-1.5 text-xs border fw-focus-ring capitalize"
                    style={{
                      borderColor: settings.radius === r ? "var(--fw-accent)" : "var(--fw-border)",
                      borderRadius: "var(--fw-radius)",
                    }}
                  >
                    {r}
                  </button>
                ))}
              </div>
            </div>
          </section>

          <section>
            <h3 className="text-xs font-semibold uppercase tracking-wider mb-2" style={{ color: "var(--fw-text-muted)" }}>
              Motion & Performance Mode
            </h3>
            <div className="flex gap-2">
              {(["full", "reduced"] as const).map((m) => (
                <button
                  key={m}
                  onClick={() => onChange({ ...settings, motion: m })}
                  className="px-3 py-1.5 text-xs border fw-focus-ring capitalize"
                  style={{
                    borderColor: settings.motion === m ? "var(--fw-accent)" : "var(--fw-border)",
                    borderRadius: "var(--fw-radius)",
                  }}
                >
                  {m === "full" ? "Full Motion" : "Reduced Motion"}
                </button>
              ))}
            </div>
          </section>

          <section>
            <h3 className="text-xs font-semibold uppercase tracking-wider mb-2" style={{ color: "var(--fw-text-muted)" }}>
              Theme JSON Import / Export
            </h3>
            <div className="flex gap-2 mb-2">
              <button
                onClick={exportTheme}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs border fw-focus-ring"
                style={{ borderColor: "var(--fw-border)", borderRadius: "var(--fw-radius)" }}
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" /> Export JSON
              </button>
            </div>
            <textarea
              aria-label="Paste Theme JSON to import"
              rows={3}
              value={importDraft}
              onChange={(e) => setImportDraft(e.target.value)}
              placeholder='{"theme":"tactical","density":"compact","radius":"sharp","motion":"reduced"}'
              className="w-full p-2 text-xs font-mono-num border bg-transparent fw-focus-ring"
              style={{ borderColor: "var(--fw-border)", borderRadius: "var(--fw-radius)" }}
            />
            {importError && <div className="text-xs text-red-400 mt-1">{importError}</div>}
            <button
              onClick={handleImport}
              className="mt-2 inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold fw-focus-ring"
              style={{ backgroundColor: "var(--fw-accent)", color: "var(--fw-accent-fg)", borderRadius: "var(--fw-radius)" }}
            >
              <Upload className="w-3.5 h-3.5" aria-hidden="true" /> Import Theme JSON
            </button>
          </section>
        </div>
      </div>
    </div>
  );
}
