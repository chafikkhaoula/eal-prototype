export type SessionUser = {
  username: string;
  actorId: string;
  organization: string;
  patients: string[];
  publicKeySPKI: string;
  profileVersion: string;
  role: string;
  allowedPages: string[];
};

export type SessionData = {
  token: string;
  user: SessionUser;
};

const STORAGE_KEY = "eal_session";

export function getStoredSession(): SessionData | null {
  if (typeof window === "undefined") {
    return null;
  }

  const raw = window.localStorage.getItem(STORAGE_KEY);
  if (!raw) {
    return null;
  }

  try {
    return JSON.parse(raw) as SessionData;
  } catch {
    return null;
  }
}

export function saveStoredSession(session: SessionData) {
  if (typeof window === "undefined") {
    return;
  }

  window.localStorage.setItem(STORAGE_KEY, JSON.stringify(session));
}

export function clearStoredSession() {
  if (typeof window === "undefined") {
    return;
  }

  window.localStorage.removeItem(STORAGE_KEY);
}

export function getDefaultPath(session: SessionData | null): string {
  if (!session) {
    return "/login";
  }

  const firstAllowed = session.user.allowedPages[0];
  return firstAllowed ?? "/unauthorized";
}

export function isPublicPath(pathname: string): boolean {
  return pathname === "/login" || pathname === "/unauthorized";
}

export function normalizePathname(pathname: string): string {
  if (pathname.startsWith("/publish")) {
    return "/publish";
  }

  if (pathname.startsWith("/consent")) {
    return "/consent";
  }

  if (pathname.startsWith("/access")) {
    return "/access";
  }

  if (pathname.startsWith("/audit")) {
    return "/audit";
  }

  return pathname;
}

export function isPathAllowed(pathname: string, session: SessionData | null): boolean {
  if (!session) {
    return false;
  }

  if (isPublicPath(pathname)) {
    return true;
  }

  const normalized = normalizePathname(pathname);
  return session.user.allowedPages.includes(normalized);
}
