"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";
import { getDefaultPath, getStoredSession } from "../lib/session";

export default function RootPage() {
  const router = useRouter();

  useEffect(() => {
    const session = getStoredSession();
    router.replace(getDefaultPath(session));
  }, [router]);

  return (
    <section className="card">
      <h3>Redirecting...</h3>
      <p className="muted">Preparing your workspace.</p>
    </section>
  );
}
