// The one Enterprise Edition destination used across CE. docs/pricing.md is
// the source of truth: EE is paid, pricing is confirmed with the team, and
// contact is through vayuxsystems.com. No price is hard-coded in the product.
export const ENTERPRISE_URL = "https://vayuxsystems.com";

/** Surfaces where CE may hint at an EE capability. Every hint links out in
 * one click; there are no modals, toasts or repeated prompts anywhere. */
export const ENTERPRISE_HINT_SURFACES = [
  "client-switcher",
  "settings",
  "login",
  "framework-packs",
  "demo",
] as const;

export type EnterpriseHintSurface = (typeof ENTERPRISE_HINT_SURFACES)[number];
