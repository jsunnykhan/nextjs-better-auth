import type { GetServerSideProps } from "next";
import Head from "next/head";
import { type AuthSession, type AuthUser, auth } from "@/lib/auth";
import {
  applyAuthResponseCookies,
  getAuthHeaders,
  getServerSession,
  readPostBody,
  type SerializableSession,
  type SerializableUser,
  serializeSessionData,
} from "@/lib/pages-auth";

interface HomePageProps {
  user: SerializableUser;
  session: SerializableSession;
  statusMessage: string | null;
}

export const getServerSideProps: GetServerSideProps<HomePageProps> = async ({
  req,
  res,
  resolvedUrl,
}) => {
  // Handle server-side POST actions (Refresh Token / Sign Out) with zero client Fetch/XHR calls
  if (req.method === "POST") {
    const body = await readPostBody(req);
    const action = body.action;

    if (action === "logout") {
      const signOutRes = await auth.api.signOut({
        headers: getAuthHeaders(req),
        asResponse: true,
      });
      applyAuthResponseCookies(res, signOutRes.headers);

      return {
        redirect: {
          destination: "/login",
          permanent: false,
        },
      };
    }

    if (action === "refresh") {
      const refreshRes = await auth.api.refreshSession({
        body: {},
        headers: getAuthHeaders(req),
        asResponse: true,
      });
      applyAuthResponseCookies(res, refreshRes.headers);

      if (!refreshRes.ok) {
        return {
          redirect: {
            destination: `/login?callbackUrl=${encodeURIComponent(resolvedUrl || "/")}`,
            permanent: false,
          },
        };
      }

      const refreshedPayload = (await refreshRes.json().catch(() => null)) as {
        session?: AuthSession;
        user?: AuthUser;
      } | null;

      if (refreshedPayload?.session && refreshedPayload?.user) {
        const serialized = serializeSessionData({
          session: refreshedPayload.session,
          user: refreshedPayload.user,
        });
        return {
          props: {
            ...serialized,
            statusMessage:
              "Session refreshed on server via /auth/refresh & /auth/me",
          },
        };
      }
    }
  }

  // Validate session (or auto-refresh via refresh_token on server if access_token expired)
  const sessionData = await getServerSession(req, res);

  if (!sessionData) {
    const callbackParam =
      resolvedUrl && resolvedUrl !== "/"
        ? `?callbackUrl=${encodeURIComponent(resolvedUrl)}`
        : "";
    return {
      redirect: {
        destination: `/login${callbackParam}`,
        permanent: false,
      },
    };
  }

  return {
    props: {
      user: sessionData.user,
      session: sessionData.session,
      statusMessage: null,
    },
  };
};

export default function HomePage({
  user,
  session,
  statusMessage,
}: HomePageProps) {
  const role = user.role;

  return (
    <>
      <Head>
        <title>Dashboard | Next.js Better Auth</title>
      </Head>
      <div className="flex min-h-screen flex-col items-center bg-zinc-50 px-4 py-12 font-sans dark:bg-black">
        <main className="w-full max-w-3xl space-y-6 rounded-2xl border border-zinc-200 bg-white p-8 shadow-sm dark:border-zinc-800 dark:bg-zinc-900">
          <div className="flex flex-col justify-between gap-4 border-b border-zinc-200 pb-6 sm:flex-row sm:items-center dark:border-zinc-800">
            <div>
              <h1 className="text-2xl font-semibold text-zinc-900 dark:text-zinc-50">
                Welcome, {user.name}
              </h1>
              <p className="mt-1 text-sm text-zinc-500 dark:text-zinc-400">
                {user.email} {user.username ? `(@${user.username})` : ""}
              </p>
            </div>
            {user.status && (
              <span className="inline-flex w-fit items-center rounded-full bg-emerald-100 px-3 py-1 text-xs font-medium text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300">
                {user.status}
              </span>
            )}
          </div>

          <section className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="rounded-xl border border-zinc-200 p-4 dark:border-zinc-800">
              <p className="text-xs font-medium uppercase tracking-wider text-zinc-400">
                Ticket No
              </p>
              <p className="mt-1 text-sm font-medium text-zinc-900 dark:text-zinc-100">
                {user.ticket_no || "—"}
              </p>
            </div>
            <div className="rounded-xl border border-zinc-200 p-4 dark:border-zinc-800">
              <p className="text-xs font-medium uppercase tracking-wider text-zinc-400">
                Division
              </p>
              <p className="mt-1 text-sm font-medium text-zinc-900 dark:text-zinc-100">
                {user.division || "—"}
              </p>
            </div>
            <div className="rounded-xl border border-zinc-200 p-4 dark:border-zinc-800">
              <p className="text-xs font-medium uppercase tracking-wider text-zinc-400">
                Department
              </p>
              <p className="mt-1 text-sm font-medium text-zinc-900 dark:text-zinc-100">
                {user.department || "—"}
              </p>
            </div>
            <div className="rounded-xl border border-zinc-200 p-4 dark:border-zinc-800">
              <p className="text-xs font-medium uppercase tracking-wider text-zinc-400">
                Team
              </p>
              <p className="mt-1 text-sm font-medium text-zinc-900 dark:text-zinc-100">
                {user.team || "—"}
              </p>
            </div>
          </section>

          {role && (
            <section className="rounded-xl border border-zinc-200 p-5 dark:border-zinc-800">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                  Role: {role.name} ({role.slug})
                </h2>
                <span className="text-xs text-zinc-500 dark:text-zinc-400">
                  Domain: {role.domain}
                </span>
              </div>

              {role.permissions?.length > 0 && (
                <div className="mt-3 space-y-2">
                  <p className="text-xs font-medium uppercase tracking-wider text-zinc-400">
                    Permissions
                  </p>
                  <div className="divide-y divide-zinc-100 rounded-lg border border-zinc-100 dark:divide-zinc-800 dark:border-zinc-800">
                    {role.permissions.map((perm) => (
                      <div
                        key={perm.path}
                        className="flex items-center justify-between px-3 py-2 text-xs"
                      >
                        <code className="font-mono text-zinc-800 dark:text-zinc-200">
                          {perm.path}
                        </code>
                        <div className="flex flex-wrap gap-1">
                          {perm.methods.map((method) => (
                            <span
                              key={method}
                              className="rounded bg-zinc-100 px-1.5 py-0.5 font-mono text-[11px] text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300"
                            >
                              {method}
                            </span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </section>
          )}

          <section className="rounded-xl border border-zinc-200 p-5 dark:border-zinc-800">
            <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
              Token Session Info (Stateless JWE Cookie)
            </h2>
            <dl className="mt-3 grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
              <div>
                <dt className="text-zinc-400">Token Type</dt>
                <dd className="mt-0.5 font-mono text-zinc-800 dark:text-zinc-200">
                  {session.token_type || "Bearer"}
                </dd>
              </div>
              <div>
                <dt className="text-zinc-400">Access Token Expires</dt>
                <dd className="mt-0.5 font-mono text-zinc-800 dark:text-zinc-200">
                  {session.access_expires || "—"}
                </dd>
              </div>
              <div>
                <dt className="text-zinc-400">Refresh Token Expires</dt>
                <dd className="mt-0.5 font-mono text-zinc-800 dark:text-zinc-200">
                  {session.refresh_expire || "—"}
                </dd>
              </div>
            </dl>
          </section>

          <div className="border-t border-zinc-200 pt-6 dark:border-zinc-800">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-center gap-3">
                <form method="POST">
                  <input type="hidden" name="action" value="refresh" />
                  <button
                    type="submit"
                    className="inline-flex items-center justify-center rounded-lg border border-zinc-300 bg-white px-4 py-2 text-sm font-medium text-zinc-800 transition hover:bg-zinc-50 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-200 dark:hover:bg-zinc-800"
                  >
                    Refresh Token
                  </button>
                </form>

                <form method="POST">
                  <input type="hidden" name="action" value="logout" />
                  <button
                    type="submit"
                    className="inline-flex items-center justify-center rounded-lg bg-zinc-900 px-4 py-2 text-sm font-medium text-white transition hover:bg-zinc-800 dark:bg-zinc-100 dark:text-zinc-900 dark:hover:bg-zinc-200"
                  >
                    Sign Out
                  </button>
                </form>
              </div>

              {statusMessage && (
                <span className="text-xs text-zinc-500 dark:text-zinc-400">
                  {statusMessage}
                </span>
              )}
            </div>
          </div>
        </main>
      </div>
    </>
  );
}
