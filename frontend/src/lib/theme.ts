export type ThemePreference = "system" | "light" | "dark";
export type ResolvedTheme = "light" | "dark";

export const THEME_STORAGE_KEY = "sampati-theme";

export function isThemePreference(value: unknown): value is ThemePreference {
  return value === "system" || value === "light" || value === "dark";
}

/** An explicit user choice always wins; otherwise follow the OS. */
export function resolveTheme(
  preference: ThemePreference,
  osPrefersDark: boolean,
): ResolvedTheme {
  if (preference === "light" || preference === "dark") return preference;
  return osPrefersDark ? "dark" : "light";
}

/**
 * Runs inline in <head> before first paint so a saved dark preference
 * never flashes a light dashboard (and vice versa) on reload/sign-in.
 */
export const THEME_INIT_SCRIPT = `(function(){try{var p=localStorage.getItem("${THEME_STORAGE_KEY}");if(p!=="light"&&p!=="dark")p="system";var dark=p==="dark"||(p==="system"&&window.matchMedia("(prefers-color-scheme: dark)").matches);var el=document.documentElement;el.dataset.theme=dark?"dark":"light";el.dataset.themePreference=p;el.classList.toggle("dark",dark);el.style.colorScheme=dark?"dark":"light";}catch(e){}})();`;

export function applyThemePreference(preference: ThemePreference): ResolvedTheme {
  const resolved = resolveTheme(
    preference,
    window.matchMedia("(prefers-color-scheme: dark)").matches,
  );
  const el = document.documentElement;
  el.dataset.theme = resolved;
  el.dataset.themePreference = preference;
  el.classList.toggle("dark", resolved === "dark");
  el.style.colorScheme = resolved;
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, preference);
  } catch {
    // Storage may be unavailable (private mode); theme still applies now.
  }
  return resolved;
}

export function storedThemePreference(): ThemePreference {
  try {
    const value = window.localStorage.getItem(THEME_STORAGE_KEY);
    return isThemePreference(value) ? value : "system";
  } catch {
    return "system";
  }
}
