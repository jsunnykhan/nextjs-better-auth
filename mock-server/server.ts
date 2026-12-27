import crypto from "node:crypto";
import express, { type Request, type Response } from "express";
import type { AuthMeData, AuthTokenData } from "../src/types/auth.ts";

const app = express();
const PORT = Number(process.env.MOCK_API_PORT || 3001);

app.use(express.json());

interface MockUser extends AuthMeData {
  password: string;
}

const MOCK_USERS: Record<string, MockUser> = {
  "admin@example.com": {
    email: "admin@example.com",
    password: "password123",
    username: "sunny.admin",
    name: "Sunny Admin",
    division: "Technology",
    department: "Platform Engineering",
    team: "Identity & Access",
    status: "ACTIVE",
    ticket_no: "EMP-1001",
    role: {
      name: "System Administrator",
      slug: "system-admin",
      domain: "core",
      permissions: [
        { path: "/api/v1/users", methods: ["GET", "POST", "PUT", "DELETE"] },
        { path: "/api/v1/roles", methods: ["GET", "POST", "PUT"] },
        { path: "/api/v1/reports", methods: ["GET"] },
      ],
    },
  },
  "user@example.com": {
    email: "user@example.com",
    password: "password123",
    username: "john.doe",
    name: "John Doe",
    division: "Operations",
    department: "Customer Success",
    team: "Support Tier 2",
    status: "ACTIVE",
    ticket_no: "EMP-2042",
    role: {
      name: "Support Specialist",
      slug: "support-specialist",
      domain: "operations",
      permissions: [
        { path: "/api/v1/tickets", methods: ["GET", "POST", "PATCH"] },
        { path: "/api/v1/customers", methods: ["GET"] },
      ],
    },
  },
};

interface TokenRecord {
  email: string;
  expiresAt: Date;
}

const accessTokens = new Map<string, TokenRecord>();
const refreshTokens = new Map<string, TokenRecord>();

const ACCESS_TOKEN_TTL_MS = 15 * 60 * 1000; // 15 minutes
const REFRESH_TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

function issueTokensForUser(email: string): AuthTokenData {
  const accessToken = `atk_${crypto.randomBytes(24).toString("hex")}`;
  const refreshToken = `rtk_${crypto.randomBytes(24).toString("hex")}`;

  const accessExpires = new Date(Date.now() + ACCESS_TOKEN_TTL_MS);
  const refreshExpire = new Date(Date.now() + REFRESH_TOKEN_TTL_MS);

  accessTokens.set(accessToken, { email, expiresAt: accessExpires });
  refreshTokens.set(refreshToken, { email, expiresAt: refreshExpire });

  console.log(`[Mock API] Issued tokens for ${email}: access_token=${accessExpires}, refresh_token=${refreshExpire}`);

  return {
    access_token: accessToken,
    access_expires: accessExpires,
    refresh_token: refreshToken,
    refresh_expire: refreshExpire,
    token_type: "Bearer",
  };
}

function getBearerToken(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (!authHeader) return null;
  const [scheme, token] = authHeader.split(" ");
  if (scheme?.toLowerCase() !== "bearer" || !token) return null;
  return token.trim();
}

/**
 * POST /api/v1/auth/login
 */
app.post("/api/v1/auth/login", (req: Request, res: Response) => {
  const { email, password } = req.body as {
    email?: string;
    password?: string;
  };

  if (!email || !password) {
    res.status(400).json({
      success: false,
      code: 400,
      message: "Email and password are required",
      data: null,
    });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const user = MOCK_USERS[normalizedEmail];

  if (!user || user.password !== password) {
    res.status(401).json({
      success: false,
      code: 401,
      message: "Invalid email or password",
      data: null,
    });
    return;
  }

  const tokenData = issueTokensForUser(user.email);

  console.log(`[Mock API] POST /api/v1/auth/login -> 201 (${user.email})`);
  res.status(201).json({
    success: true,
    code: 201,
    data: tokenData,
  });
});

/**
 * POST /api/v1/auth/refresh
 */
app.post("/api/v1/auth/refresh", (req: Request, res: Response) => {
  const bodyToken = (req.body as { refresh_token?: string } | undefined)
    ?.refresh_token;
  const headerToken = getBearerToken(req);
  const refreshToken = bodyToken || headerToken;

  if (!refreshToken) {
    res.status(401).json({
      success: false,
      code: 401,
      message: "Refresh token is required",
      data: null,
    });
    return;
  }

  const record = refreshTokens.get(refreshToken);
  if (!record || record.expiresAt.getTime() <= Date.now()) {
    refreshTokens.delete(refreshToken);
    res.status(401).json({
      success: false,
      code: 401,
      message: "Invalid or expired refresh token",
      data: null,
    });
    return;
  }

  // Rotate refresh token
  refreshTokens.delete(refreshToken);
  const tokenData = issueTokensForUser(record.email);

  console.log(`[Mock API] POST /api/v1/auth/refresh -> 201 (${record.email})`);
  res.status(201).json({
    success: true,
    code: 201,
    data: tokenData,
  });
});

/**
 * GET /api/v1/auth/me
 */
app.get("/api/v1/auth/me", (req: Request, res: Response) => {
  const accessToken = getBearerToken(req);

  if (!accessToken) {
    res.status(401).json({
      success: false,
      code: 401,
      message: "Missing Bearer access token",
      data: null,
    });
    return;
  }

  const record = accessTokens.get(accessToken);
  if (!record || record.expiresAt.getTime() <= Date.now()) {
    accessTokens.delete(accessToken);
    res.status(401).json({
      success: false,
      code: 401,
      message: "Invalid or expired access token",
      data: null,
    });
    return;
  }

  const user = MOCK_USERS[record.email];
  if (!user) {
    res.status(404).json({
      success: false,
      code: 404,
      message: "User not found",
      data: null,
    });
    return;
  }

  const { password: _password, ...profile } = user;

  console.log(`[Mock API] GET /api/v1/auth/me -> 200 (${user.email})`);
  res.status(200).json({
    success: true,
    code: 200,
    data: profile,
  });
});

app.listen(PORT, () => {
  console.log(
    `Mock Auth API Server running at http://localhost:${PORT}/api/v1`,
  );
  console.log("Demo accounts:");
  console.log("  1) admin@example.com / password123");
  console.log("  2) user@example.com  / password123");
});
