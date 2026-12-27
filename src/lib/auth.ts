import {
  betterAuth,
  type GenericEndpointContext,
  generateId,
} from "better-auth";
import {
  APIError,
  createAuthEndpoint,
  createAuthMiddleware,
} from "better-auth/api";
import {
  decodeCookieCache,
  deleteSessionCookie,
  expireCookie,
  getChunkedCookie,
  setSessionCookie,
} from "better-auth/cookies";
import {
  fetchUserProfile,
  loginWithCredentials,
  refreshAuthTokens,
} from "@/lib/auth-api";
import type { AuthMeData, AuthTokenData, UserRole } from "@/types/auth";

const DEFAULT_ACCESS_TTL_MS = 15 * 60 * 1000; // 15 minutes fallback
const DEFAULT_REFRESH_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days fallback
const ACCESS_EXPIRY_BUFFER_MS = 5 * 1000; // 5 seconds buffer

function toValidDate(
  value: string | Date | undefined,
  fallbackMs: number,
): Date {
  if (value instanceof Date && !Number.isNaN(value.getTime())) {
    return value;
  }
  if (typeof value === "string") {
    const parsed = new Date(value);
    if (!Number.isNaN(parsed.getTime())) {
      return parsed;
    }
  }
  return new Date(Date.now() + fallbackMs);
}

interface StoredRefreshCookiePayload {
  refresh_token: string;
  refresh_expire: string;
}

interface SignInEmailBody {
  email?: string;
  password?: string;
  callbackURL?: string;
  rememberMe?: boolean;
  refresh_token?: string;
}

interface RefreshTokenBody {
  refresh_token?: string;
  callbackURL?: string;
}

async function readRefreshTokenFromContext(
  ctx: GenericEndpointContext,
): Promise<{
  refreshToken: string | null;
  refreshExpire: Date | null;
}> {
  // 1. Check existing session_data cookie cache first
  const sessionDataCookie = getChunkedCookie(
    ctx,
    ctx.context.authCookies.sessionData.name,
  );
  if (sessionDataCookie) {
    const decoded = await decodeCookieCache(ctx, sessionDataCookie);
    const cachedSession = decoded?.session?.session as
      | Record<string, unknown>
      | undefined;
    if (
      cachedSession &&
      typeof cachedSession.refresh_token === "string" &&
      cachedSession.refresh_token
    ) {
      const expireDate = cachedSession.refresh_expire
        ? toValidDate(
            cachedSession.refresh_expire as string | Date,
            DEFAULT_REFRESH_TTL_MS,
          )
        : null;
      if (!expireDate || expireDate.getTime() > Date.now()) {
        return {
          refreshToken: cachedSession.refresh_token,
          refreshExpire: expireDate,
        };
      }
    }
  }

  // 2. Check signed better-auth.refresh_token cookie
  const refreshCookieDef = ctx.context.createAuthCookie("refresh_token");
  const rawSignedRefresh = await ctx.getSignedCookie(
    refreshCookieDef.name,
    ctx.context.secret,
  );

  if (rawSignedRefresh) {
    try {
      const parsed = JSON.parse(rawSignedRefresh) as StoredRefreshCookiePayload;
      if (parsed?.refresh_token) {
        const expireDate = parsed.refresh_expire
          ? new Date(parsed.refresh_expire)
          : null;
        if (
          !expireDate ||
          Number.isNaN(expireDate.getTime()) ||
          expireDate.getTime() > Date.now()
        ) {
          return {
            refreshToken: parsed.refresh_token,
            refreshExpire: expireDate,
          };
        }
      }
    } catch {
      return {
        refreshToken: rawSignedRefresh,
        refreshExpire: null,
      };
    }
  }

  return { refreshToken: null, refreshExpire: null };
}

function clearAllAuthCookies(ctx: GenericEndpointContext): void {
  deleteSessionCookie(ctx);
  const refreshCookieDef = ctx.context.createAuthCookie("refresh_token");
  expireCookie(ctx, refreshCookieDef);
}

async function createAndStoreStatelessSession(
  ctx: GenericEndpointContext,
  tokens: AuthTokenData,
  meData: AuthMeData,
  dontRememberMe = false,
) {
  const now = new Date();
  const accessExpiresDate = toValidDate(
    tokens.access_expires,
    DEFAULT_ACCESS_TTL_MS,
  );
  const refreshExpireDate = toValidDate(
    tokens.refresh_expire,
    DEFAULT_REFRESH_TTL_MS,
  );

  const maxAgeSeconds = Math.max(
    Math.floor((refreshExpireDate.getTime() - Date.now()) / 1000),
    60,
  );

  const userId = String(meData.ticket_no || meData.username || meData.email);

  const user = {
    id: userId,
    email: meData.email.toLowerCase(),
    emailVerified: true,
    name: meData.name,
    image: null,
    createdAt: now,
    updatedAt: now,
    division: meData.division,
    department: meData.department,
    team: meData.team,
    status: meData.status,
    ticket_no: meData.ticket_no,
    username: meData.username,
    role: meData.role,
  };

  const session = {
    id: generateId(),
    userId,
    token: generateId(32),
    expiresAt: refreshExpireDate,
    createdAt: now,
    updatedAt: now,
    ipAddress:
      ctx.headers?.get("x-forwarded-for")?.split(",")[0]?.trim() ||
      ctx.headers?.get("x-real-ip") ||
      "",
    userAgent: ctx.headers?.get("user-agent") || "",
    access_token: tokens.access_token,
    access_expires: accessExpiresDate,
    refresh_token: tokens.refresh_token,
    refresh_expire: refreshExpireDate,
    token_type: tokens.token_type || "Bearer",
  };

  // Persist session_token and encrypted session_data cookie cache
  await setSessionCookie(ctx, { session, user }, dontRememberMe, {
    maxAge: dontRememberMe ? undefined : maxAgeSeconds,
  });

  // Also persist signed refresh_token cookie synced to refresh_expire
  const refreshCookieDef = ctx.context.createAuthCookie("refresh_token", {
    maxAge: dontRememberMe ? undefined : maxAgeSeconds,
  });
  await ctx.setSignedCookie(
    refreshCookieDef.name,
    JSON.stringify({
      refresh_token: tokens.refresh_token,
      refresh_expire: refreshExpireDate.toISOString(),
    } satisfies StoredRefreshCookiePayload),
    ctx.context.secret,
    refreshCookieDef.attributes,
  );

  return { session, user };
}

function sanitizeCallbackUrl(url?: string): string | undefined {
  if (!url) return undefined;
  if (url.startsWith("/") && !url.startsWith("//")) {
    return url;
  }
  try {
    const parsed = new URL(url);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return url;
    }
  } catch {
    // ignore invalid URL
  }
  return "/";
}

export const externalCredentialAuthPlugin = () => ({
  id: "external-credential-auth",
  hooks: {
    after: [
      {
        matcher: (ctx: { path?: string }) => ctx.path === "/sign-out",
        handler: createAuthMiddleware(async (ctx) => {
          const refreshCookieDef =
            ctx.context.createAuthCookie("refresh_token");
          expireCookie(ctx, refreshCookieDef);
        }),
      },
    ],
  },
  endpoints: {
    /**
     * Override POST /sign-in/email:
     * 1. First check if a valid refresh_token already exists -> if so, try updating session via /auth/refresh
     * 2. Otherwise (or if refresh fails and credentials are provided), authenticate via /auth/login
     * 3. Fetch user info from /auth/me using the access_token
     * 4. Store tokens + user info in stateless Better Auth session cookies and handle callbackURL
     */
    signInEmail: createAuthEndpoint(
      "/sign-in/email",
      {
        method: "POST",
        metadata: {
          $Infer: {
            body: {} as SignInEmailBody,
          },
        },
      },
      async (ctx) => {
        const body = (ctx.body || {}) as SignInEmailBody;
        const { email, password, callbackURL, rememberMe, refresh_token } =
          body;

        let tokens: AuthTokenData | null = null;

        // Step 1: First check if a refresh token exists and try refreshing the session
        const { refreshToken: storedRefreshToken } =
          await readRefreshTokenFromContext(ctx);
        const candidateRefreshToken = refresh_token || storedRefreshToken;

        if (candidateRefreshToken) {
          try {
            tokens = await refreshAuthTokens(candidateRefreshToken);
          } catch {
            // Refresh failed; if email & password were provided, fall back to /auth/login
            tokens = null;
          }
        }

        // Step 2: If no refresh token succeeded, authenticate with email & password via /auth/login
        if (!tokens) {
          if (!email || !password) {
            clearAllAuthCookies(ctx);
            throw new APIError("BAD_REQUEST", {
              message: "Email and password are required to sign in",
            });
          }
          tokens = await loginWithCredentials(email, password);
        }

        // Step 3: Fetch user info from /auth/me
        const meData = await fetchUserProfile(
          tokens.access_token,
          tokens.token_type,
        );

        // Step 4: Store tokens and user profile in stateless Better Auth session
        const { session, user } = await createAndStoreStatelessSession(
          ctx,
          tokens,
          meData,
          rememberMe === false,
        );

        const safeCallbackURL = sanitizeCallbackUrl(callbackURL);

        return ctx.json({
          redirect: Boolean(safeCallbackURL),
          token: session.token,
          url: safeCallbackURL,
          user,
          session,
        });
      },
    ),

    /**
     * Explicit endpoint POST /refresh-token to refresh the session via /auth/refresh + /auth/me
     */
    refreshSession: createAuthEndpoint(
      "/refresh-token",
      {
        method: "POST",
        metadata: {
          $Infer: {
            body: {} as RefreshTokenBody,
          },
        },
      },
      async (ctx) => {
        const body = (ctx.body || {}) as RefreshTokenBody;
        const { refreshToken: storedRefreshToken } =
          await readRefreshTokenFromContext(ctx);
        const candidateRefreshToken = body.refresh_token || storedRefreshToken;

        if (!candidateRefreshToken) {
          clearAllAuthCookies(ctx);
          throw new APIError("UNAUTHORIZED", {
            message: "No refresh token available",
          });
        }

        try {
          const tokens = await refreshAuthTokens(candidateRefreshToken);
          const meData = await fetchUserProfile(
            tokens.access_token,
            tokens.token_type,
          );
          const { session, user } = await createAndStoreStatelessSession(
            ctx,
            tokens,
            meData,
            false,
          );
          const safeCallbackURL = sanitizeCallbackUrl(body.callbackURL);

          return ctx.json({
            redirect: Boolean(safeCallbackURL),
            token: session.token,
            url: safeCallbackURL,
            session,
            user,
          });
        } catch (error) {
          clearAllAuthCookies(ctx);
          if (error instanceof APIError) {
            throw error;
          }
          throw new APIError("UNAUTHORIZED", {
            message: "Failed to refresh session",
          });
        }
      },
    ),

    /**
     * Override GET /get-session:
     * - Reads the stateless cookie cache.
     * - If access_token is still valid, returns { session, user } immediately.
     * - If access_token is expired (or session cache expired) and refresh_token is valid,
     *   automatically refreshes via /auth/refresh and /auth/me and updates the session cookie.
     */
    getSession: createAuthEndpoint(
      "/get-session",
      {
        method: ["GET", "POST"],
        requireHeaders: true,
      },
      async (ctx) => {
        ctx.setHeader("cache-control", "no-store");
        ctx.setHeader("pragma", "no-cache");

        const sessionCookieToken = await ctx.getSignedCookie(
          ctx.context.authCookies.sessionToken.name,
          ctx.context.secret,
        );
        const sessionDataCookie = getChunkedCookie(
          ctx,
          ctx.context.authCookies.sessionData.name,
        );

        const decodedPayload = sessionDataCookie
          ? await decodeCookieCache(ctx, sessionDataCookie)
          : null;

        const forceRefresh =
          ctx.query?.disableCookieCache === "true" ||
          ctx.query?.disableCookieCache === true;

        if (
          sessionCookieToken &&
          decodedPayload?.session &&
          decodedPayload.session.session.token === sessionCookieToken &&
          !forceRefresh
        ) {
          const cachedSession = decodedPayload.session.session;
          const cachedUser = decodedPayload.session.user;

          const accessExpiresRaw = (cachedSession as Record<string, unknown>)
            .access_expires as string | Date | undefined;
          const accessExpires = accessExpiresRaw
            ? new Date(accessExpiresRaw).getTime()
            : new Date(cachedSession.expiresAt).getTime();

          // If access_token is still valid, return cached session + user
          if (
            Number.isFinite(accessExpires) &&
            accessExpires > Date.now() + ACCESS_EXPIRY_BUFFER_MS
          ) {
            ctx.context.session = {
              session: cachedSession,
              user: cachedUser,
            };
            return ctx.json({
              session: cachedSession,
              user: cachedUser,
            });
          }
        }

        // Otherwise, check if we have a valid refresh_token to refresh the session
        const { refreshToken } = await readRefreshTokenFromContext(ctx);
        if (!refreshToken) {
          if (sessionCookieToken || sessionDataCookie) {
            clearAllAuthCookies(ctx);
          }
          ctx.context.session = null;
          return ctx.json(null);
        }

        try {
          const tokens = await refreshAuthTokens(refreshToken);
          const meData = await fetchUserProfile(
            tokens.access_token,
            tokens.token_type,
          );
          const { session, user } = await createAndStoreStatelessSession(
            ctx,
            tokens,
            meData,
            false,
          );
          ctx.context.session = { session, user };
          return ctx.json({ session, user });
        } catch {
          clearAllAuthCookies(ctx);
          ctx.context.session = null;
          return ctx.json(null);
        }
      },
    ),
  },
});

export const auth = betterAuth({
  baseURL: process.env.BETTER_AUTH_URL || "http://localhost:3000",
  secret: process.env.BETTER_AUTH_SECRET,
  emailAndPassword: {
    enabled: true,
  },
  session: {
    expiresIn: 60 * 60 * 24 * 7, // 7 days
    cookieCache: {
      enabled: true,
      strategy: "jwe",
      maxAge: 60 * 60 * 24 * 7,
      refreshCache: true,
    },
    additionalFields: {
      access_token: {
        type: "string",
        required: false,
      },
      access_expires: {
        type: "date",
        required: false,
      },
      refresh_token: {
        type: "string",
        required: false,
      },
      refresh_expire: {
        type: "date",
        required: false,
      },
      token_type: {
        type: "string",
        required: false,
      },
    },
  },
  user: {
    additionalFields: {
      division: {
        type: "string",
        required: false,
      },
      department: {
        type: "string",
        required: false,
      },
      team: {
        type: "string",
        required: false,
      },
      status: {
        type: "string",
        required: false,
      },
      ticket_no: {
        type: "string",
        required: false,
      },
      username: {
        type: "string",
        required: false,
      },
      role: {
        type: "json",
        required: false,
      },
    },
  },
  plugins: [externalCredentialAuthPlugin()],
});

export type SessionData = typeof auth.$Infer.Session;
export type AuthSession = SessionData["session"] & {
  access_token?: string;
  access_expires?: string | Date;
  refresh_token?: string;
  refresh_expire?: string | Date;
  token_type?: "Bearer" | string;
};
export type AuthUser = SessionData["user"] & {
  division?: string;
  department?: string;
  team?: string;
  status?: string;
  ticket_no?: string;
  username?: string;
  role?: UserRole;
};
