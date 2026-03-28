"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import {
  clearStoredSession,
  getDefaultPath,
  getStoredSession,
  isPathAllowed,
  isPublicPath,
  type SessionData,
} from "../lib/session";

function EALLogo() {
  return (
    <svg
      className="brandLogo"
      viewBox="0 0 256 256"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-label="EAL logo"
      role="img"
    >
      <defs>
        <linearGradient id="bg" x1="32" y1="24" x2="224" y2="232" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#4F46E5" />
          <stop offset="1" stopColor="#06B6D4" />
        </linearGradient>
        <linearGradient id="inner" x1="76" y1="72" x2="180" y2="184" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#FFFFFF" stopOpacity="0.98" />
          <stop offset="1" stopColor="#EAF6FF" stopOpacity="0.95" />
        </linearGradient>
      </defs>

      <rect x="32" y="24" width="192" height="192" rx="44" fill="url(#bg)" />
      <rect x="46" y="38" width="164" height="164" rx="34" fill="white" fillOpacity="0.08" />
      <path
        d="M128 62L176 82V118C176 151.5 156.2 181.4 128 194C99.8 181.4 80 151.5 80 118V82L128 62Z"
        fill="url(#inner)"
      />
      <path
        d="M128 72L167 88.6V118C167 145.8 151.1 170.3 128 181.4C104.9 170.3 89 145.8 89 118V88.6L128 72Z"
        fill="#FFFFFF"
        fillOpacity="0.5"
      />
      <rect x="104" y="86" width="48" height="12" rx="6" fill="#4F46E5" fillOpacity="0.16" />
      <rect x="122" y="74" width="12" height="36" rx="6" fill="#4F46E5" fillOpacity="0.16" />
      <path
        d="M94 130H109L118 116L129 145L139 126L147 134H162"
        stroke="#4F46E5"
        strokeWidth="8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="95" cy="158" r="7" fill="#06B6D4" />
      <circle cx="128" cy="158" r="7" fill="#4F46E5" />
      <circle cx="161" cy="158" r="7" fill="#06B6D4" />
      <path
        d="M95 158H161"
        stroke="#4F46E5"
        strokeOpacity="0.25"
        strokeWidth="6"
        strokeLinecap="round"
      />
    </svg>
  );
}

const NAV_ITEMS = [
  { href: "/publish", label: "Publish" },
  { href: "/consent", label: "Consent" },
  { href: "/access", label: "Access" },
  { href: "/audit", label: "Audit" },
  { href: "/benchmark", label: "Benchmark" },
];

export default function AuthShell({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  const pathname = usePathname();
  const router = useRouter();

  const [ready, setReady] = useState(false);
  const [session, setSession] = useState<SessionData | null>(null);

  useEffect(() => {
    const currentSession = getStoredSession();
    setSession(currentSession);

    if (!currentSession && !isPublicPath(pathname)) {
      router.replace("/login");
      setReady(true);
      return;
    }

    if (currentSession && pathname === "/login") {
      router.replace(getDefaultPath(currentSession));
      setReady(true);
      return;
    }

    if (currentSession && !isPublicPath(pathname) && !isPathAllowed(pathname, currentSession)) {
      router.replace("/unauthorized");
      setReady(true);
      return;
    }

    setReady(true);
  }, [pathname, router]);

  const visibleNavItems = useMemo(() => {
    if (!session) {
      return [];
    }

    return NAV_ITEMS.filter((item) => session.user.allowedPages.includes(item.href));
  }, [session]);

  function handleLogout() {
    clearStoredSession();
    setSession(null);
    router.replace("/login");
  }

  if (!ready) {
    return null;
  }

  return (
    <div className="shell">
      <header className="header">
        <div className="brandRow">
          <div className="brandLogoWrap">
            <EALLogo />
          </div>

          <div>
            <h1>EAL Platform</h1>
            <p className="muted">
              {session
                ? `Logged in as ${session.user.username} (${session.user.role})`
                : "Login and role-based access control"}
            </p>
          </div>
        </div>

        {session ? (
          <nav className="nav">
            {visibleNavItems.map((item) => (
              <Link key={item.href} href={item.href}>
                {item.label}
              </Link>
            ))}

            <button type="button" className="tabButton" onClick={handleLogout}>
              Logout
            </button>
          </nav>
        ) : null}
      </header>

      <main className="main">{children}</main>
    </div>
  );
}
