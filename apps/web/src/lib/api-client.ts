// Browser-side helpers for calling the same-origin proxy (/api/v1/*). No secrets live here.

export class ProxyError extends Error {
  constructor(
    public status: number,
    public detail: string,
  ) {
    super(detail);
  }
}

export const IN_PROGRESS_STATUSES = ["queued", "running", "waiting_for_agent"];

async function parse<T>(res: Response): Promise<T> {
  if (res.status === 204) return undefined as T;
  const data = (await res.json().catch(() => ({ detail: `Request failed (${res.status})` }))) as T & { detail?: string };
  if (!res.ok) throw new ProxyError(res.status, data?.detail || `Request failed (${res.status})`);
  return data;
}

export async function proxyGet<T>(path: string): Promise<T> {
  const res = await fetch(`/api/v1${path}`, { cache: "no-store", headers: { Accept: "application/json" } });
  return parse<T>(res);
}

export async function proxySend<T>(method: "POST" | "PUT" | "PATCH" | "DELETE", path: string, body?: unknown): Promise<T> {
  const res = await fetch(`/api/v1${path}`, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: "no-store",
  });
  return parse<T>(res);
}

export function describeError(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}
