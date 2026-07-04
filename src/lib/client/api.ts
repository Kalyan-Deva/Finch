// Thin fetch wrappers for the sync API. The interesting part is what's
// absent: no function here ever takes a password or key parameter — by the
// time bytes reach this layer they are protocol values or ciphertext.

import type {
  PushItemsRequest,
  PushItemsResponse,
  SignupRequest,
  SrpStartRequest,
  SrpStartResponse,
  SrpVerifyRequest,
  SrpVerifyResponse,
  VaultResponse,
} from "../api-types";

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

async function post<T>(path: string, body: unknown, token?: string): Promise<T> {
  const res = await fetch(path, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const err = (await res.json().catch(() => ({}))) as { error?: string };
    throw new ApiError(res.status, err.error ?? `Request failed (${res.status})`);
  }
  return res.json() as Promise<T>;
}

export function apiSignup(req: SignupRequest): Promise<{ ok: true }> {
  return post("/api/signup", req);
}

export function apiSrpStart(req: SrpStartRequest): Promise<SrpStartResponse> {
  return post("/api/srp/start", req);
}

export function apiSrpVerify(req: SrpVerifyRequest): Promise<SrpVerifyResponse> {
  return post("/api/srp/verify", req);
}

export async function apiPullVault(token: string): Promise<VaultResponse> {
  const res = await fetch("/api/vault", {
    headers: { authorization: `Bearer ${token}` },
  });
  if (!res.ok) throw new ApiError(res.status, `Vault pull failed (${res.status})`);
  return res.json() as Promise<VaultResponse>;
}

export function apiPushItems(token: string, req: PushItemsRequest): Promise<PushItemsResponse> {
  return post("/api/vault/items", req, token);
}
