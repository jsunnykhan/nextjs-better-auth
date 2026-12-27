import type { GetServerSideProps } from "next";
import Head from "next/head";
import { auth } from "@/lib/auth";
import {
  applyAuthResponseCookies,
  getAuthHeaders,
  getServerSession,
  readPostBody,
} from "@/lib/pages-auth";

interface LoginPageProps {
  callbackUrl: string;
  defaultEmail: string;
  error: string | null;
}

function getSafeCallbackUrl(raw?: string | string[]): string {
  const value = Array.isArray(raw) ? raw[0] : raw;
  if (!value) return "/";
  if (value.startsWith("/") && !value.startsWith("//")) {
    return value;
  }
  return "/";
}

export const getServerSideProps: GetServerSideProps<LoginPageProps> = async ({
  req,
  res,
  query,
}) => {
  const queryCallbackUrl = getSafeCallbackUrl(
    query.callbackUrl || query.callbackURL,
  );

  // Handle server-side form POST (no client Fetch/XHR in browser Network tab)
  if (req.method === "POST") {
    const body = await readPostBody(req);
    const email = (body.email || "").trim();
    const password = body.password || "";
    const callbackUrl = getSafeCallbackUrl(
      body.callbackUrl || queryCallbackUrl,
    );

    const signInResponse = await auth.api.signInEmail({
      body: {
        email,
        password,
        callbackURL: callbackUrl,
      },
      headers: getAuthHeaders(req),
      asResponse: true,
    });

    applyAuthResponseCookies(res, signInResponse.headers);

    if (signInResponse.ok) {
      return {
        redirect: {
          destination: callbackUrl,
          permanent: false,
        },
      };
    }

    const errorPayload = (await signInResponse.json().catch(() => null)) as {
      message?: string;
    } | null;

    return {
      props: {
        callbackUrl,
        defaultEmail: email,
        error: errorPayload?.message || "Invalid email or password",
      },
    };
  }

  // On GET: First check if session or refresh_token exists (auto-refreshes via /auth/refresh + /auth/me)
  const existingSession = await getServerSession(req, res);
  if (existingSession) {
    return {
      redirect: {
        destination: queryCallbackUrl,
        permanent: false,
      },
    };
  }

  return {
    props: {
      callbackUrl: queryCallbackUrl,
      defaultEmail: "",
      error: null,
    },
  };
};

export default function LoginPage({
  callbackUrl,
  defaultEmail,
  error,
}: LoginPageProps) {
  return (
    <>
      <Head>
        <title>Sign In | Next.js Better Auth</title>
      </Head>
      <div className="flex min-h-screen flex-1 items-center justify-center bg-zinc-50 px-4 py-12 font-sans dark:bg-black">
        <div className="w-full max-w-md rounded-2xl border border-zinc-200 bg-white p-8 shadow-sm dark:border-zinc-800 dark:bg-zinc-900">
          <div className="mb-6">
            <h1 className="text-2xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-50">
              Sign in to your account
            </h1>
            <p className="mt-1 text-sm text-zinc-500 dark:text-zinc-400">
              Enter your email and password to continue
            </p>
          </div>

          {error && (
            <div
              role="alert"
              className="mb-4 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700 dark:border-red-900/50 dark:bg-red-950/50 dark:text-red-300"
            >
              {error}
            </div>
          )}

          <form method="POST" className="space-y-4">
            <input type="hidden" name="callbackUrl" value={callbackUrl} />

            <div>
              <label
                htmlFor="email"
                className="block text-sm font-medium text-zinc-700 dark:text-zinc-300"
              >
                Email
              </label>
              <input
                id="email"
                name="email"
                type="email"
                autoComplete="email"
                required
                defaultValue={defaultEmail}
                placeholder="you@example.com"
                className="mt-1.5 block w-full rounded-lg border border-zinc-300 bg-white px-3.5 py-2.5 text-sm text-zinc-900 placeholder-zinc-400 focus:border-zinc-900 focus:outline-none focus:ring-1 focus:ring-zinc-900 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100 dark:focus:border-zinc-100 dark:focus:ring-zinc-100"
              />
            </div>

            <div>
              <label
                htmlFor="password"
                className="block text-sm font-medium text-zinc-700 dark:text-zinc-300"
              >
                Password
              </label>
              <input
                id="password"
                name="password"
                type="password"
                autoComplete="current-password"
                required
                placeholder="••••••••"
                className="mt-1.5 block w-full rounded-lg border border-zinc-300 bg-white px-3.5 py-2.5 text-sm text-zinc-900 placeholder-zinc-400 focus:border-zinc-900 focus:outline-none focus:ring-1 focus:ring-zinc-900 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100 dark:focus:border-zinc-100 dark:focus:ring-zinc-100"
              />
            </div>

            <button
              type="submit"
              className="mt-2 inline-flex w-full items-center justify-center rounded-lg bg-zinc-900 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-zinc-800 dark:bg-zinc-100 dark:text-zinc-900 dark:hover:bg-zinc-200"
            >
              Sign in
            </button>
          </form>

          <div className="mt-6 rounded-lg border border-zinc-200 bg-zinc-50 p-3 text-xs text-zinc-600 dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-400">
            <p className="font-medium text-zinc-800 dark:text-zinc-200">
              Mock Server Demo Credentials:
            </p>
            <p className="mt-1 font-mono">admin@example.com / password123</p>
            <p className="font-mono">user@example.com / password123</p>
          </div>
        </div>
      </div>
    </>
  );
}
