"use client";

import React from "react";

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <main className="flex min-h-screen items-center justify-center bg-surface px-4">
      <div className="max-w-md rounded-2xl border border-line bg-card p-8 text-center shadow-sm">
        <h1 className="text-xl font-bold text-primary">Something went wrong</h1>
        <p className="mt-2 text-sm text-muted">{error.message || "An unexpected error occurred."}</p>
        <button
          type="button"
          onClick={reset}
          className="mt-5 rounded-lg bg-action px-4 py-2 text-sm font-semibold text-action-text hover:bg-action-hover"
        >
          Try again
        </button>
      </div>
    </main>
  );
}
