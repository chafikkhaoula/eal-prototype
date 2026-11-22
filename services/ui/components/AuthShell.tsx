"use client";

import Link from "next/link";
import { clearSigningKey } from "../lib/signing";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import {
  clearStoredSession,
  getDefaultPath,
  getStoredSession,
  isPathAllowed,
  isPublicPath,
  normalizePathname,
  type SessionData,
} from "../lib/session";

type IconName = "publish" | "consent" | "access" | "audit" | "benchmark" | "logout";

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
        <linearGradient id="eal-bg" x1="32" y1="24" x2="224" y2="232" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#0F766E" />
          <stop offset="1" stopColor="#0891B2" />
        </linearGradient>
        <linearGradient id="eal-inner" x1="76" y1="72" x2="180" y2="184" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#FFFFFF" stopOpacity="0.98" />
          <stop offset="1" stopColor="#E6FFFB" stopOpacity="0.95" />
        </linearGradient>
      </defs>
      <rect x="32" y="24" width="192" height="192" rx="44" fill="url(#eal-bg)" />
      <rect x="46" y="38" width="164" height="164" rx="34" fill="white" fillOpacity="0.08" />
      <path d="M128 62L176 82V118C176 151.5 156.2 181.4 128 194C99.8 181.4 80 151.5 80 118V82L128 62Z" fill="url(#eal-inner)" />
      <path d="M128 72L167 88.6V118C167 145.8 151.1 170.3 128 181.4C104.9 170.3 89 145.8 89 118V88.6L128 72Z" fill="#FFFFFF" fillOpacity="0.5" />
      <rect x="104" y="86" width="48" height="12" rx="6" fill="#0F766E" fillOpacity="0.16" />
      <rect x="122" y="74" width="12" height="36" rx="6" fill="#0F766E" fillOpacity="0.16" />
      <path d="M94 130H109L118 116L129 145L139 126L147 134H162" stroke="#0F766E" strokeWidth="8" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="95" cy="158" r="7" fill="#0891B2" />
      <circle cx="128" cy="158" r="7" fill="#0F766E" />
      <circle cx="161" cy="158" r="7" fill="#0891B2" />
      <path d="M95 158H161" stroke="#0F766E" strokeOpacity="0.25" strokeWidth="6" strokeLinecap="round" />
    </svg>
  );
}

function NavIcon({ name }: { name: IconName }) {
  const paths: Record<IconName, React.ReactNode> = {
    publish: <><path d="M12 16V4" /><path d="m7 9 5-5 5 5" /><path d="M5 15v4a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-4" /></>,
    consent: <><path d="M9 11 12 14 22 4" /><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11" /></>,
    access: <><circle cx="12" cy="8" r="4" /><path d="M4 21a8 8 0 0 1 16 0" /><path d="m16.5 13.5 2 2 4-4" /></>,
    audit: <><path d="M9 5H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3" /><path d="M9 3h6v4H9z" /><path d="m14 14 2 2 5-5" /></>,
    benchmark: <><path d="M4 19V9" /><path d="M10 19V5" /><path d="M16 19v-7" /><path d="M22 19V3" /><path d="M2 21h22" /></>,
    logout: <><path d="M10 17l5-5-5-5" /><path d="M15 12H3" /><path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4" /></>,
  };

  return (
    <svg className="navIcon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {paths[name]}
    </svg>
  );
}

const NAV_ITEMS: Array<{ href: string; label: string; description: string; icon: IconName }> = [
  { href: "/publish", label: "Publish", description: "Clinical data", icon: "publish" },
  { href: "/consent", label: "Consent", description: "Sharing policies", icon: "consent" },
  { href: "/access", label: "Access", description: "Policy decisions", icon: "access" },
  { href: "/audit", label: "Audit", description: "Evidence timeline", icon: "audit" },
];

export default function AuthShell({ children }: Readonly<{ children: React.ReactNode }>) {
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
    if (currentSession && pathname === "/login" && new URLSearchParams(window.location.search).get("activate") !== "1") {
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
    if (!session) return [];
    return NAV_ITEMS.filter((item) => session.user.allowedPages.includes(item.href));
  }, [session]);

  const currentPath = normalizePathname(pathname);
  const currentItem = NAV_ITEMS.find((item) => item.href === currentPath);
  const initials = session?.user.username.slice(0, 2).toUpperCase() ?? "EA";

  function handleLogout() {
    clearSigningKey();
    clearStoredSession();
    setSession(null);
    router.replace("/login");
  }

  if (!ready) {
    return (
      <div className="loadingScreen" role="status" aria-live="polite">
        <div className="loadingMark"><EALLogo /></div>
        <span>Loading EAL workspace…</span>
      </div>
    );
  }

  if (!session || pathname === "/login") {
    return (
      <div className="publicShell">
        <a className="skipLink" href="#main-content">Skip to content</a>
        <header className="publicHeader">
          <Link className="publicBrand" href="/login" aria-label="EAL Platform login">
            <span className="publicBrandMark"><EALLogo /></span>
            <span><strong>EAL Platform</strong><small>E-Health Accountability Layer</small></span>
          </Link>
          <span className="environmentPill"><span className="statusDot" /> Research prototype</span>
        </header>
        <main id="main-content" className="publicMain">{children}</main>
        <footer className="publicFooter">Privacy-aware clinical data accountability</footer>
      </div>
    );
  }

  return (
    <div className="appShell">
      <a className="skipLink" href="#main-content">Skip to content</a>
      <aside className="sidebar">
        <Link className="sidebarBrand" href={getDefaultPath(session)} aria-label="EAL Platform home">
          <span className="sidebarLogo"><EALLogo /></span>
          <span className="sidebarBrandText"><strong>EAL</strong><small>Accountability Layer</small></span>
        </Link>

        <div className="sidebarSectionLabel">Workspace</div>
        <nav className="sidebarNav" aria-label="Primary navigation">
          {visibleNavItems.map((item) => {
            const active = currentPath === item.href;
            return (
              <Link key={item.href} href={item.href} className={active ? "navLink navLinkActive" : "navLink"} aria-current={active ? "page" : undefined}>
                <span className="navIconWrap"><NavIcon name={item.icon} /></span>
                <span className="navCopy"><strong>{item.label}</strong><small>{item.description}</small></span>
              </Link>
            );
          })}
        </nav>

        <div className="sidebarFooter">
          <div className="userCard">
            <span className="userAvatar" aria-hidden="true">{initials}</span>
            <span className="userCopy"><strong>{session.user.username}</strong><small>{session.user.role}</small></span>
            <button type="button" className="iconButton" onClick={handleLogout} aria-label="Log out" title="Log out"><NavIcon name="logout" /></button>
          </div>
        </div>
      </aside>

      <div className="workspace">
        <header className="topbar">
          <div><span className="topbarEyebrow">EAL workspace</span><h1>{currentItem?.label ?? (pathname === "/unauthorized" ? "Access restricted" : "Platform")}</h1></div>
          <div className="topbarStatus" aria-label="Platform status">
            <span className="statusDot" />
            <span><strong>Accountability layer</strong><small>Ledger-backed evidence</small></span>
          </div>
        </header>
        <main id="main-content" className="main">{children}</main>
      </div>
    </div>
  );
}
