import type { IncomingMessage, ServerResponse } from "node:http";
import { splitSetCookieHeader } from "better-auth/cookies";
import { fromNodeHeaders } from "better-auth/node";
import { type AuthSession, type AuthUser, auth } from "@/lib/auth";
import type { UserRole } from "@/types/auth";

export interface SerializableSession {
  id: string;
  userId: string;
  token: string;
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
  access_expires: string | null;
  refresh_expire: string | null;
  token_type: string;
}

export interface SerializableUser {
  id: string;
  email: string;
  name: string;
  username: string | null;
  ticket_no: string | null;
  division: string | null;
  department: string | null;
  team: string | null;
  status: string | null;
  role: UserRole | null;
}

export function applyAuthResponseCookies(
  res: ServerResponse,
  responseHeaders: Headers,
): void {
  const rawSetCookies =
    typeof responseHeaders.getSetCookie === "function"
      ? responseHeaders.getSetCookie()
      : splitSetCookieHeader(responseHeaders.get("set-cookie") || "");

  if (!rawSetCookies.length) return;

  const existing = res.getHeader("Set-Cookie");
  const existingList: string[] = Array.isArray(existing)
    ? existing.map(String)
    : existing
      ? [String(existing)]
      : [];

  res.setHeader("Set-Cookie", [...existingList, ...rawSetCookies]);
}

export async function readPostBody(
  req: IncomingMessage,
): Promise<Record<string, string>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf-8").trim();
  if (!raw) return {};

  const contentType = req.headers["content-type"] || "";
  if (contentType.includes("application/json")) {
    try {
      return JSON.parse(raw) as Record<string, string>;
    } catch {
      return {};
    }
  }

  const params = new URLSearchParams(raw);
  const result: Record<string, string> = {};
  for (const [key, value] of params.entries()) {
    result[key] = value;
  }
  return result;
}

function toIsoOrNull(val: unknown): string | null {
  if (!val) return null;
  const d = val instanceof Date ? val : new Date(String(val));
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

export function serializeSessionData(raw: {
  session: AuthSession;
  user: AuthUser;
}): {
  session: SerializableSession;
  user: SerializableUser;
} {
  const { session, user } = raw;
  return {
    session: {
      id: String(session.id),
      userId: String(session.userId),
      token: String(session.token),
      expiresAt: toIsoOrNull(session.expiresAt) || new Date().toISOString(),
      createdAt: toIsoOrNull(session.createdAt) || new Date().toISOString(),
      updatedAt: toIsoOrNull(session.updatedAt) || new Date().toISOString(),
      access_expires: toIsoOrNull(session.access_expires),
      refresh_expire: toIsoOrNull(session.refresh_expire),
      token_type: String(session.token_type || "Bearer"),
    },
    user: {
      id: String(user.id),
      email: String(user.email),
      name: String(user.name),
      username: user.username ? String(user.username) : null,
      ticket_no: user.ticket_no ? String(user.ticket_no) : null,
      division: user.division ? String(user.division) : null,
      department: user.department ? String(user.department) : null,
      team: user.team ? String(user.team) : null,
      status: user.status ? String(user.status) : null,
      role: (user.role as UserRole) || null,
    },
  };
}

export function getAuthHeaders(req: IncomingMessage): Headers {
  const headers = fromNodeHeaders(req.headers);
  headers.delete("content-type");
  headers.delete("content-length");
  return headers;
}

export async function getServerSession(
  req: IncomingMessage,
  res: ServerResponse,
): Promise<{
  session: SerializableSession;
  user: SerializableUser;
} | null> {
  const response = await auth.api.getSession({
    headers: getAuthHeaders(req),
    asResponse: true,
  });

  applyAuthResponseCookies(res, response.headers);

  if (!response.ok) return null;
  const payload = (await response.json().catch(() => null)) as {
    session?: AuthSession;
    user?: AuthUser;
  } | null;

  if (!payload?.session || !payload?.user) return null;

  return serializeSessionData({
    session: payload.session,
    user: payload.user,
  });
}
