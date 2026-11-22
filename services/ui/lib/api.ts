import { clearEalSession, getAuthToken } from "./auth";

const RAW_API_BASE =
  process.env.NEXT_PUBLIC_API_BASE_URL ||
  process.env.NEXT_PUBLIC_API_URL ||
  "/backend";

export const API_BASE = RAW_API_BASE.replace(/\/$/, "");

export class ApiError extends Error {
  constructor(message: string, public status: number, public data: unknown) { super(message); this.name = "ApiError"; }
}

export class AuthenticationError extends Error {
  constructor(message = "Authentication required") {
    super(message);
    this.name = "AuthenticationError";
  }
}

function clearAllAuthentication(): void {
  clearEalSession();

  if (typeof window === "undefined") {
    return;
  }

  window.localStorage.removeItem("eal_session");
  window.sessionStorage.removeItem("eal_session");

  window.localStorage.removeItem("token");
  window.sessionStorage.removeItem("token");

  window.localStorage.removeItem("access_token");
  window.sessionStorage.removeItem("access_token");

  window.localStorage.removeItem("accessToken");
  window.sessionStorage.removeItem("accessToken");

  window.localStorage.removeItem("authToken");
  window.sessionStorage.removeItem("authToken");
}

function buildUrl(path: string): string {
  if (/^https?:\/\//i.test(path)) {
    return path;
  }

  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  return `${API_BASE}${normalizedPath}`;
}

async function parseResponse(response: Response): Promise<unknown> {
  const text = await response.text();

  if (!text) {
    return {};
  }

  try {
    return JSON.parse(text);
  } catch {
    return { detail: text };
  }
}

function getErrorMessage(data: unknown, status: number): string {
  if (
    typeof data === "object" &&
    data !== null &&
    "detail" in data
  ) {
    const detail = (data as { detail?: unknown }).detail;

    if (typeof detail === "string") {
      return detail;
    }
    if (detail && typeof detail === "object" && "message" in detail && typeof detail.message === "string") {
      return detail.message;
    }

    return JSON.stringify(detail);
  }

  if (
    typeof data === "object" &&
    data !== null &&
    "message" in data
  ) {
    return String((data as { message?: unknown }).message);
  }

  return `Request failed with HTTP ${status}`;
}

export async function authenticatedFetch(
  path: string,
  options: RequestInit = {}
): Promise<Response> {
  const token = getAuthToken();

  if (!token) {
    clearAllAuthentication();
    throw new AuthenticationError(
      "Missing authentication token. Please sign in again."
    );
  }

  const headers = new Headers(options.headers);

  if (!headers.has("Accept")) {
    headers.set("Accept", "application/json");
  }

  const isFormData =
    typeof FormData !== "undefined" &&
    options.body instanceof FormData;

  /*
   * Do not set Content-Type manually for FormData.
   * The browser must generate the multipart boundary.
   */
  if (
    !headers.has("Content-Type") &&
    options.body !== undefined &&
    !isFormData
  ) {
    headers.set("Content-Type", "application/json");
  }

  headers.set("Authorization", `Bearer ${token}`);

  const response = await fetch(buildUrl(path), {
    ...options,
    headers,
  });

  if (response.status === 401) {
    clearAllAuthentication();
    throw new AuthenticationError(
      "Your session has expired. Please sign in again."
    );
  }

  return response;
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const response = await authenticatedFetch(path, options);
  const data = await parseResponse(response);

  if (!response.ok) {
    throw new ApiError(getErrorMessage(data, response.status), response.status, data);
  }

  return data as T;
}

export async function apiGet<T = unknown>(
  path: string
): Promise<T> {
  return apiRequest<T>(path, {
    method: "GET",
  });
}

export async function apiPost<T = unknown>(
  path: string,
  payload?: unknown
): Promise<T> {
  return apiRequest<T>(path, {
    method: "POST",
    body:
      payload === undefined
        ? undefined
        : JSON.stringify(payload),
  });
}

export async function apiPostForm<T = unknown>(
  path: string,
  formData: FormData
): Promise<T> {
  return apiRequest<T>(path, {
    method: "POST",
    body: formData,
  });
}

export async function apiPut<T = unknown>(
  path: string,
  payload?: unknown
): Promise<T> {
  return apiRequest<T>(path, {
    method: "PUT",
    body:
      payload === undefined
        ? undefined
        : JSON.stringify(payload),
  });
}

export async function apiPatch<T = unknown>(
  path: string,
  payload?: unknown
): Promise<T> {
  return apiRequest<T>(path, {
    method: "PATCH",
    body:
      payload === undefined
        ? undefined
        : JSON.stringify(payload),
  });
}

export async function apiDelete<T = unknown>(
  path: string
): Promise<T> {
  return apiRequest<T>(path, {
    method: "DELETE",
  });
}

export async function publicFetch(
  path: string,
  options: RequestInit = {}
): Promise<Response> {
  const headers = new Headers(options.headers);

  if (!headers.has("Accept")) {
    headers.set("Accept", "application/json");
  }

  const isFormData =
    typeof FormData !== "undefined" &&
    options.body instanceof FormData;

  if (
    !headers.has("Content-Type") &&
    options.body !== undefined &&
    !isFormData
  ) {
    headers.set("Content-Type", "application/json");
  }

  return fetch(buildUrl(path), {
    ...options,
    headers,
  });
}

export async function apiPostPublic<T = unknown>(
  path: string,
  payload?: unknown
): Promise<T> {
  const response = await publicFetch(path, {
    method: "POST",
    body:
      payload === undefined
        ? undefined
        : JSON.stringify(payload),
  });

  const data = await parseResponse(response);

  if (!response.ok) {
    throw new ApiError(getErrorMessage(data, response.status), response.status, data);
  }

  return data as T;
}

