import { useEffect, useState } from "react";

export type ThemePref = "system" | "light" | "dark";

const storageKey = "ca-manager-theme";
const media = () => window.matchMedia("(prefers-color-scheme: dark)");

function readPref(): ThemePref {
  try {
    const v = localStorage.getItem(storageKey);
    if (v === "light" || v === "dark") return v;
  } catch {
    // localStorage not available – use the system setting
  }
  return "system";
}

function apply(pref: ThemePref) {
  const dark = pref === "dark" || (pref === "system" && media().matches);
  document.documentElement.classList.toggle("dark", dark);
}

/** Appearance (system/light/dark), stored in the browser. */
export function useTheme(): [ThemePref, (p: ThemePref) => void] {
  const [pref, setPref] = useState<ThemePref>(readPref);

  useEffect(() => {
    apply(pref);
    if (pref !== "system") return;
    const m = media();
    const onChange = () => apply("system");
    m.addEventListener("change", onChange);
    return () => m.removeEventListener("change", onChange);
  }, [pref]);

  function set(p: ThemePref) {
    try {
      if (p === "system") localStorage.removeItem(storageKey);
      else localStorage.setItem(storageKey, p);
    } catch {
      // ignore
    }
    setPref(p);
  }
  return [pref, set];
}
