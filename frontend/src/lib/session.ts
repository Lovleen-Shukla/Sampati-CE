// Session expiry and return-path helpers (#141).
//
// The browser session cookie is HttpOnly, so the dashboard learns when
// the session ends from the API (`session_expires_at`) and warns the
// user before it runs out. When a session does end, the page the user
// was on is preserved and they are returned there after signing in
// again, instead of losing their place silently.

/** Warn this long before the session ends. */
export const SESSION_WARNING_MS = 5 * 60 * 1000;

/** Where the pre-expiry page is kept across the sign-in round trip. */
export const RETURN_TO_KEY = "sampati_return_to";

export type SessionState = "active" | "expiring" | "expired" | "unknown";

/**
 * Classify a session from its expiry time. An unparseable or missing
 * expiry is "unknown": the UI must not invent a warning, and the
 * server stays the source of truth for whether the session is valid.
 */
export function sessionState(
  expiresAt: string | null | undefined,
  now: number = Date.now()
): SessionState {
  if (!expiresAt) return "unknown";
  const expiry = Date.parse(expiresAt);
  if (!Number.isFinite(expiry)) return "unknown";
  if (expiry <= now) return "expired";
  if (expiry - now <= SESSION_WARNING_MS) return "expiring";
  return "active";
}

/** Whole minutes left, rounded up, never below 1 while still valid. */
export function minutesUntilExpiry(
  expiresAt: string | null | undefined,
  now: number = Date.now()
): number | null {
  if (!expiresAt) return null;
  const expiry = Date.parse(expiresAt);
  if (!Number.isFinite(expiry) || expiry <= now) return null;
  return Math.max(1, Math.ceil((expiry - now) / 60000));
}

/**
 * Only same-site paths may be used as a return target. Absolute URLs,
 * protocol-relative URLs and the login page itself are rejected so a
 * crafted link can never bounce a freshly signed-in admin elsewhere.
 */
export function safeReturnTo(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const value = raw.trim();
  if (!value.startsWith("/") || value.startsWith("//") || value.startsWith("/\\")) {
    return null;
  }
  if (value === "/login" || value.startsWith("/login?") || value.startsWith("/login#")) {
    return null;
  }
  return value;
}

/** Remember the current page so sign-in can return the user to it. */
export function rememberReturnTo(path: string): void {
  const safe = safeReturnTo(path);
  if (!safe || typeof window === "undefined") return;
  try {
    window.sessionStorage.setItem(RETURN_TO_KEY, safe);
  } catch {
    // Storage can be unavailable (private mode); the ?next= parameter
    // on the login URL still carries the return path.
  }
}

/** Read and clear the remembered return page, if any. */
export function takeReturnTo(): string | null {
  if (typeof window === "undefined") return null;
  try {
    const value = window.sessionStorage.getItem(RETURN_TO_KEY);
    window.sessionStorage.removeItem(RETURN_TO_KEY);
    return safeReturnTo(value);
  } catch {
    return null;
  }
}

/** Login URL that returns the user to `path` after signing in. */
export function loginUrlFor(path: string): string {
  const safe = safeReturnTo(path);
  return safe ? `/login?next=${encodeURIComponent(safe)}` : "/login";
}
