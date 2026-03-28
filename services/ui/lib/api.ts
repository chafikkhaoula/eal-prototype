import { getStoredSession } from "./session";

export const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000";

async function parseResponse(response: Response) {
  const text = await response.text();

  if (!text) {
    return {};
  }

  try {
    return JSON.parse(text);
  } catch {
    return { raw: text };
  }
}

function buildAuthHeaders(skipAuth = false): HeadersInit {
  const headers: HeadersInit = {};

  if (skipAuth) {
    return headers;
  }

  const session = getStoredSession();
  if (session?.token) {
    headers["Authorization"] = `Bearer ${session.token}`;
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
    throw new Error(JSON.stringify(data));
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
    throw new Error(JSON.stringify(data));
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
    throw new Error(JSON.stringify(data));
  }

  return data;
}
