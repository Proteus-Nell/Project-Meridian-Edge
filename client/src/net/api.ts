// REST client: errors are uniform - callers get a status code
// and a generic message, never server internals. The session token lives in
// JS memory only and is attached as a bearer header.

import { ACK_MAX_IDS } from "../crypto/constants";
import { toBase64 } from "../util/base64";

/** A request that has not answered by now is abandoned. Without a bound, one
 * stalled connection holds the command lane busy forever, and a busy lane is
 * exactly what suspends the idle auto-lock. */
const REQUEST_TIMEOUT_MS = 30_000;

export class ApiError extends Error {
  constructor(public readonly status: number) {
    super("request_failed");
    this.name = "ApiError";
  }

  /** A send refused because its recipient's queue on the server is already at
   * its byte cap (507, wire code `queue_full`). Distinct from 429, which is
   * about the sender's own pace: this clears only when the recipient collects. */
  get queueFull(): boolean {
    return this.status === 507;
  }
}

async function requestJson<T>(
  method: "GET" | "POST",
  path: string,
  body: unknown,
  token?: string,
): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) {
    headers["content-type"] = "application/json";
  }
  if (token !== undefined) {
    headers["authorization"] = `Bearer ${token}`;
  }
  const res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? null : JSON.stringify(body),
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  if (!res.ok) {
    throw new ApiError(res.status);
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
}

export interface RegisterResponse {
  readonly uid: string;
  readonly recovery_codes: readonly string[];
}

export function register(ikPub: Uint8Array): Promise<RegisterResponse> {
  return requestJson<RegisterResponse>("POST", "/v1/register", { ik_pub: toBase64(ikPub) });
}

export interface RecoverResponse {
  readonly uid: string;
  readonly recovery_codes: readonly string[]; // full replacement set, shown once
}

/** Redeem a recovery code and enroll `ikPub` as the account's new identity
 * key. The server destroys every artifact of the old identity. */
export function recover(uid: string, code: string, ikPub: Uint8Array): Promise<RecoverResponse> {
  return requestJson<RecoverResponse>("POST", "/v1/recover", {
    uid,
    code,
    ik_pub: toBase64(ikPub),
  });
}

export interface ChallengeResponse {
  readonly nonce: string; // hex
  readonly timestamp: number;
  readonly origin: string; // the origin the server bound; signed verbatim
}

export function loginChallenge(uid: string): Promise<ChallengeResponse> {
  return requestJson<ChallengeResponse>("POST", "/v1/login/challenge", { uid });
}

export interface TokenResponse {
  readonly token: string;
}

export function loginVerify(
  uid: string,
  nonce: string,
  signature: Uint8Array,
): Promise<TokenResponse> {
  return requestJson<TokenResponse>("POST", "/v1/login/verify", {
    uid,
    nonce,
    signature: toBase64(signature),
  });
}

export function logout(token: string): Promise<void> {
  return requestJson<void>("POST", "/v1/logout", undefined, token);
}

export interface SessionInfo {
  readonly age_seconds: number; // since the session started
  readonly idle_seconds: number; // since it was last used
  readonly current: boolean; // the session making this request
}

export function sessions(token: string): Promise<{ sessions: SessionInfo[] }> {
  return requestJson<{ sessions: SessionInfo[] }>("GET", "/v1/sessions", undefined, token);
}

/** Sign out every OTHER session, keeping this one; returns how many were
 * revoked. Signing out this device is what logout() does. */
export function logoutAll(token: string): Promise<{ revoked: number }> {
  return requestJson<{ revoked: number }>("POST", "/v1/logout/all", undefined, token);
}

/** Destroy the account server-side: prekeys, queued ciphertext, sessions,
 * recovery codes and the account row itself. Irreversible, and unlike
 * recover() there is nothing left to take back afterwards. Used by the duress
 * passphrase; the UID becomes unknown to the server, indistinguishable from
 * one that never existed. */
export function deleteAccount(token: string): Promise<void> {
  return requestJson<void>("POST", "/v1/account/delete", undefined, token);
}

export function uploadSpk(token: string, pub: Uint8Array, sig: Uint8Array): Promise<void> {
  return requestJson<void>(
    "POST",
    "/v1/keys/spk",
    { spk_pub: toBase64(pub), spk_sig: toBase64(sig) },
    token,
  );
}

export function uploadOpks(
  token: string,
  pubs: readonly Uint8Array[],
  rootSig: Uint8Array,
): Promise<void> {
  return requestJson<void>(
    "POST",
    "/v1/keys/opks",
    { opks: pubs.map(toBase64), root_sig: toBase64(rootSig) },
    token,
  );
}

export interface KeysStatusResponse {
  readonly spk_uploaded_at: number | null;
  readonly opk_count: number;
}

export function keysStatus(token: string): Promise<KeysStatusResponse> {
  return requestJson<KeysStatusResponse>("GET", "/v1/keys/status", undefined, token);
}

export interface WireBundleOpk {
  readonly pub: string;
  readonly index: number;
  readonly leaf_hashes: readonly string[];
  readonly root_sig: string;
}

export interface WireBundle {
  readonly ik_pub: string;
  readonly spk_pub: string;
  readonly spk_sig: string;
  readonly opk: WireBundleOpk | null;
}

/** consumeOpk=false is the identity-binding path: it must never drain the
 * target's one-time prekeys. */
export function fetchBundle(token: string, uid: string, consumeOpk = true): Promise<WireBundle> {
  const suffix = consumeOpk ? "" : "?opk=0";
  return requestJson<WireBundle>("GET", `/v1/bundles/${uid}${suffix}`, undefined, token);
}

export function sendMessage(
  token: string,
  recipientUid: string,
  envelope: Uint8Array,
): Promise<void> {
  return requestJson<void>(
    "POST",
    "/v1/messages",
    { recipient_uid: recipientUid, envelope: toBase64(envelope) },
    token,
  );
}

export interface InboxMessage {
  readonly id: number;
  readonly envelope: string;
}

export function fetchMessages(token: string): Promise<{ messages: InboxMessage[] }> {
  return requestJson<{ messages: InboxMessage[] }>("GET", "/v1/messages", undefined, token);
}

/** Acknowledge (delete) queued messages. The server takes at most
 * ACK_MAX_IDS ids per request, so a larger backlog goes in slices; one request
 * for all of it would be refused whole and leave every id queued. */
export async function ackMessages(token: string, ids: readonly number[]): Promise<void> {
  for (let i = 0; i < ids.length; i += ACK_MAX_IDS) {
    await requestJson<void>(
      "POST",
      "/v1/messages/ack",
      { ids: ids.slice(i, i + ACK_MAX_IDS) },
      token,
    );
  }
}
