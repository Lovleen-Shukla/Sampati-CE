// Which workspace the browser is talking to. The demo workspace has its own session token,
// kept apart from the real one, and every request to it carries the X-Sampati-Workspace header.

export const WORKSPACE_HEADER = "X-Sampati-Workspace";
export const TOKEN_KEY = "sampati_token";
export const DEMO_TOKEN_KEY = "sampati_demo_token";
export const WORKSPACE_KEY = "sampati_workspace";
export const DEMO_GUIDE_KEY = "sampati_demo_guide_dismissed";

export type KeyValueStore = Pick<Storage, "getItem" | "setItem" | "removeItem">;

function browserStore(): KeyValueStore | null {
  return typeof window !== "undefined" ? window.localStorage : null;
}

export function isDemoMode(store: KeyValueStore | null = browserStore()): boolean {
  if (!store) return false;
  return store.getItem(WORKSPACE_KEY) === "demo" && Boolean(store.getItem(DEMO_TOKEN_KEY));
}

/** Switch to the demo workspace. The real session token is left where it is. */
export function enterDemo(token: string, store: KeyValueStore | null = browserStore()): void {
  if (!store) return;
  store.setItem(DEMO_TOKEN_KEY, token);
  store.setItem(WORKSPACE_KEY, "demo");
  store.removeItem(DEMO_GUIDE_KEY);
}

/** Back to the real workspace. Only demo state is cleared. */
export function leaveDemo(store: KeyValueStore | null = browserStore()): void {
  if (!store) return;
  store.removeItem(DEMO_TOKEN_KEY);
  store.removeItem(WORKSPACE_KEY);
  store.removeItem(DEMO_GUIDE_KEY);
}

/**
 * Auth headers for a request. `primary` forces the real workspace even while the demo is open,
 * which the demo management calls need.
 */
export function sessionHeaders(
  primary = false,
  store: KeyValueStore | null = browserStore()
): Record<string, string> {
  if (!store) return {};
  const headers: Record<string, string> = {};
  if (!primary && isDemoMode(store)) {
    headers.Authorization = `Bearer ${store.getItem(DEMO_TOKEN_KEY)}`;
    headers[WORKSPACE_HEADER] = "demo";
    return headers;
  }
  const token = store.getItem(TOKEN_KEY);
  if (token) headers.Authorization = `Bearer ${token}`;
  return headers;
}

/** A file saved from the demo workspace says so in its name. */
export function labelledFileName(name: string, demo: boolean): string {
  if (!demo) return name;
  return name.startsWith("sampati-") ? name.replace("sampati-", "sampati-DEMO-") : `DEMO-${name}`;
}

/** The demo session is over when the workspace was reset, removed or the token expired. */
export function demoSessionEnded(status: number): boolean {
  return status === 401 || status === 410;
}
