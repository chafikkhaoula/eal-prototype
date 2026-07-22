export const EAL_SESSION_KEY = "eal_session";

export interface EalSession {
  token: string;
  user?: {
    username?: string;
    role?: string;
    allowedPages?: string[];
    [key: string]: unknown;
  };
}

function readStoredSession(): string | null {
  if (typeof window === "undefined") {
    return null;
  }

  return (
    window.localStorage.getItem(EAL_SESSION_KEY) ||
    window.sessionStorage.getItem(EAL_SESSION_KEY)
  );
}

export function getEalSession(): EalSession | null {
  const rawSession = readStoredSession();

  if (!rawSession) {
    return null;
  }

  try {
    const parsed = JSON.parse(rawSession) as Record<string, unknown>;

    const token =
      typeof parsed.token === "string"
        ? parsed.token
        : typeof parsed.access_token === "string"
          ? parsed.access_token
          : typeof parsed.accessToken === "string"
            ? parsed.accessToken
            : null;

    if (!token || token.trim().length === 0) {
      return null;
    }

    return {
      ...parsed,
      token,
    } as EalSession;
  } catch {
    return null;
  }
}

export function getAuthToken(): string | null {
  const sessionToken = getEalSession()?.token;

  if (sessionToken) {
    return sessionToken;
  }

  if (typeof window === "undefined") {
    return null;
  }

  return (
    window.localStorage.getItem("token") ||
    window.sessionStorage.getItem("token") ||
    window.localStorage.getItem("access_token") ||
    window.sessionStorage.getItem("access_token") ||
    window.localStorage.getItem("accessToken") ||
    window.sessionStorage.getItem("accessToken") ||
    window.localStorage.getItem("authToken") ||
    window.sessionStorage.getItem("authToken")
  );
}

export function clearEalSession(): void {
  if (typeof window === "undefined") {
    return;
  }

  window.localStorage.removeItem(EAL_SESSION_KEY);
  window.sessionStorage.removeItem(EAL_SESSION_KEY);

  window.localStorage.removeItem("token");
  window.sessionStorage.removeItem("token");

  window.localStorage.removeItem("access_token");
  window.sessionStorage.removeItem("access_token");

  window.localStorage.removeItem("accessToken");
  window.sessionStorage.removeItem("accessToken");

  window.localStorage.removeItem("authToken");
  window.sessionStorage.removeItem("authToken");
}
