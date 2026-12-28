"use client";

import React, { createContext, useContext, useEffect, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import { api } from "./api-client";
import type { Role, User } from "./openapi.types";
import { enterDemo as storeDemoSession, isDemoMode, leaveDemo } from "./workspace";

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  hasRole: (min: Role) => boolean;
  refreshUser: () => Promise<void>;
  setSession: (token: string, user: User) => void;
  logout: () => Promise<void>;
  /** True while the browser is looking at the demo workspace. */
  demo: boolean;
  /** Whether this instance offers a demo workspace at all. */
  demoAvailable: boolean;
  enterDemo: (bootstrapToken?: string) => Promise<void>;
  resetDemo: (bootstrapToken?: string) => Promise<void>;
  removeDemo: (bootstrapToken?: string) => Promise<void>;
  exitDemo: () => void;
}

const ROLE_RANK: Record<Role, number> = { viewer: 1, editor: 2, admin: 3 };
const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [demo, setDemo] = useState(false);
  const [demoAvailable, setDemoAvailable] = useState(false);
  const pathname = usePathname();
  const router = useRouter();

  const refreshUser = async () => {
    try {
      const me = await api.me();
      setUser(me);
    } catch {
      setUser(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setDemo(isDemoMode());
    refreshUser();
    api
      .authStatus()
      .then((s) => setDemoAvailable(Boolean(s.demo_available) || s.workspace === "demo"))
      .catch(() => setDemoAvailable(false));
  }, []);

  useEffect(() => {
    if (!loading && !user && pathname !== "/login") {
      router.replace("/login");
    }
  }, [loading, user, pathname, router]);

  const setSession = (_token: string, nextUser: User) => {
    // Primary browser sessions rely on the HttpOnly cookie set by the backend.
    if (typeof window !== "undefined") {
      window.localStorage.removeItem("sampati_token");
    }
    setUser(nextUser);
  };

  // A full page load, so no screen keeps data from the other workspace in memory.
  const reloadTo = (path: string) => {
    if (typeof window !== "undefined") window.location.assign(path);
  };

  const enterDemo = async (bootstrapToken?: string) => {
    const session = await api.demoStart(bootstrapToken);
    storeDemoSession(session.access_token);
    reloadTo("/");
  };

  const resetDemo = async (bootstrapToken?: string) => {
    const session = await api.demoReset(bootstrapToken);
    storeDemoSession(session.access_token);
    reloadTo("/");
  };

  const exitDemo = () => {
    leaveDemo();
    reloadTo("/");
  };

  const removeDemo = async (bootstrapToken?: string) => {
    await api.demoRemove(bootstrapToken);
    exitDemo();
  };

  const logout = async () => {
    if (isDemoMode()) {
      // "Sign out" inside the demo leaves the demo; the real session is not touched.
      exitDemo();
      return;
    }
    try {
      await api.logout();
    } catch {
      // ignore
    }
    if (typeof window !== "undefined") {
      window.localStorage.removeItem("sampati_token");
    }
    setUser(null);
    router.replace("/login");
  };

  const hasRole = (min: Role) => {
    if (!user) return false;
    return ROLE_RANK[user.role] >= ROLE_RANK[min];
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        hasRole,
        refreshUser,
        setSession,
        logout,
        demo,
        demoAvailable,
        enterDemo,
        resetDemo,
        removeDemo,
        exitDemo,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
