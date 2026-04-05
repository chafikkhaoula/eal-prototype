const API_BASE = "/backend";

export { API_BASE };

type StoredSession = {
  token?: string;
  username?: string;
  role?: string;
  allowedPages?: string[];
};

function safeJsonParse<T>(raw: string): T | null {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

function normalizeToken(value: unknown): string | null {
  if (typeof value !== "string") return null;

  const trimmed = value.trim();
  if (!trimmed) return null;

  if (trimmed.startsWith("Bearer ")) {
    return trimmed.slice("Bearer ".length).trim();
  }

  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    const parsed = safeJsonParse<string>(trimmed);
    if (typeof parsed === "string" && parsed.trim()) {
      return parsed.trim();
    }
  }

  return trimmed;
}

function getStoredSession(): StoredSession | null {
  if (typeof window === "undefined") return null;

  const raw = localStorage.getItem("eal_session") || sessionStorage.getItem("eal_session");
  if (!raw) return null;

  return safeJsonParse<StoredSession>(raw);
}

function getStoredToken(): string | null {
  if (typeof window === "undefined") return null;

  // 1) Prefer the structured session used by the app
  const session = getStoredSession();
  const sessionToken = normalizeToken(session?.token);
  if (sessionToken) return sessionToken;

  // 2) Fallback to raw token key
  const rawToken =
    localStorage.getItem("token") ||
    sessionStorage.getItem("token") ||
    localStorage.getItem("authToken") ||
    sessionStorage.getItem("authToken") ||
    localStorage.getItem("accessToken") ||
    sessionStorage.getItem("accessToken");

  const normalized = rawToken ? normalizeToken(rawToken) : null;
  if (normalized) return normalized;

  return null;
}

async function parseResponse(response: Response) {
  const text = await response.text();
  if (!text) return {};

  try {
    return JSON.parse(text);
  } catch {
    return { raw: text };
  }
}

function buildAuthHeaders(skipAuth = false): HeadersInit {
  const headers: HeadersInit = {};

  if (skipAuth) return headers;

  const token = getStoredToken();
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }

  return headers;
}

export async function apiGet(path: string) {
  const response = await fetch(`${API_BASE}${path}`, {
    method: "GET",
    cache: "no-store",
    headers: buildAuthHeaders(),
  });

  const data = await parseResponse(response);

  if (!response.ok) {
    throw new Error(
      typeof data === "object" ? JSON.stringify(data) : "Request failed"
    );
  }

  return data;
}

export async function apiPost(path: string, body: unknown) {
  const skipAuth = path === "/auth/login";

  const response = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...buildAuthHeaders(skipAuth),
    },
    body: JSON.stringify(body),
  });

  const data = await parseResponse(response);

  if (!response.ok) {
    throw new Error(
      typeof data === "object" ? JSON.stringify(data) : "Request failed"
    );
  }

  return data;
}

export async function apiPostForm(path: string, formData: FormData) {
  const response = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: buildAuthHeaders(),
    body: formData,
  });

  const data = await parseResponse(response);

  if (!response.ok) {
    throw new Error(
      typeof data === "object" ? JSON.stringify(data) : "Request failed"
    );
  }

  return data;
}

export { getStoredSession, getStoredToken };
