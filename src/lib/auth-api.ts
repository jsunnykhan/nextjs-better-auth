import axios from "axios";
import { APIError } from "better-auth/api";
import type { ApiResponse, AuthMeData, AuthTokenData } from "@/types/auth";

function getApiBaseUrl(): string {
  const raw =
    process.env.API_BASE_URL ||
    process.env.AUTH_API_URL ||
    "http://localhost:3001/api/v1";
  return raw.replace(/\/+$/, "");
}

export const apiClient = axios.create({
  baseURL: getApiBaseUrl(),
  headers: {
    "Content-Type": "application/json",
    Accept: "application/json",
  },
});

function extractAxiosErrorMessage(
  error: unknown,
  fallbackMessage: string,
): string {
  if (axios.isAxiosError<ApiResponse<unknown>>(error)) {
    return error.response?.data?.message || error.message || fallbackMessage;
  }
  return error instanceof Error ? error.message : fallbackMessage;
}

export async function loginWithCredentials(
  email: string,
  password: string,
): Promise<AuthTokenData> {
  try {
    const { data: body } = await apiClient.post<ApiResponse<AuthTokenData>>(
      "/auth/login",
      { email, password },
    );

    if (!body?.success || !body?.data?.access_token) {
      throw new APIError("UNAUTHORIZED", {
        message: body?.message || "Invalid email or password",
      });
    }

    return body.data;
  } catch (error) {
    if (error instanceof APIError) {
      throw error;
    }
    throw new APIError("UNAUTHORIZED", {
      message: extractAxiosErrorMessage(error, "Invalid email or password"),
    });
  }
}

export async function refreshAuthTokens(
  refreshToken: string,
): Promise<AuthTokenData> {
  try {
    const { data: body } = await apiClient.post<ApiResponse<AuthTokenData>>(
      "/auth/refresh",
      { refresh_token: refreshToken },
      {
        headers: {
          Authorization: `Bearer ${refreshToken}`,
        },
      },
    );

    if (!body?.success || !body?.data?.access_token) {
      throw new APIError("UNAUTHORIZED", {
        message: body?.message || "Failed to refresh token",
      });
    }

    return body.data;
  } catch (error) {
    if (error instanceof APIError) {
      throw error;
    }
    throw new APIError("UNAUTHORIZED", {
      message: extractAxiosErrorMessage(error, "Failed to refresh token"),
    });
  }
}

export async function fetchUserProfile(
  accessToken: string,
  tokenType: string = "Bearer",
): Promise<AuthMeData> {
  try {
    const { data: body } = await apiClient.get<ApiResponse<AuthMeData>>(
      "/auth/me",
      {
        headers: {
          Authorization: `${tokenType} ${accessToken}`,
        },
      },
    );

    if (!body?.data) {
      throw new APIError("UNAUTHORIZED", {
        message: body?.message || "Failed to fetch user profile (/auth/me)",
      });
    }

    return body.data;
  } catch (error) {
    if (error instanceof APIError) {
      throw error;
    }
    throw new APIError("UNAUTHORIZED", {
      message: extractAxiosErrorMessage(
        error,
        "Failed to fetch user profile (/auth/me)",
      ),
    });
  }
}
