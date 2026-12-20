// Serve the owner app on the personal domain. No sign-in credentials, session
// database, or journal entries live in this repository. Forward only Daymark
// traffic to the owner's separate Pages project where identity is verified.
const origin = "https://jacobschroeder.com";
const service = "https://ellensburgtechguy-website.pages.dev";
const cookieName = /^__Host-daymark-(session|challenge)=[a-f0-9]{64}$/;
const fail = (status) =>
  new Response(
    status === 503
      ? "Daymark is unavailable. Please try again."
      : "Not available.",
    {
      status,
      headers: {
        "Cache-Control": "no-store",
        "X-Robots-Tag": "noindex",
        "Content-Type": "text/plain; charset=utf-8",
      },
    },
  );

export async function onRequest({ request }) {
  const url = new URL(request.url);
  if (
    url.origin !== origin ||
    !/^\/daymark(?:\/[a-z0-9./_-]*)?$/.test(url.pathname) ||
    url.pathname.includes("..")
  )
    return fail(404);
  const method = request.method;
  if (!["GET", "HEAD", "POST"].includes(method)) return fail(405);
  const source = request.headers.get("Sec-Fetch-Site");
  if (
    method === "POST" &&
    (request.headers.get("Origin") !== origin ||
      (source && source !== "same-origin") ||
      request.headers.get("X-Daymark") !== "1" ||
      request.headers.get("Content-Type")?.split(";")[0] !== "application/json")
  )
    return fail(403);
  if (Number(request.headers.get("Content-Length")) > 12 * 1024 * 1024)
    return fail(413);
  const headers = new Headers({ "X-Daymark-Front": origin });
  const cookies = (request.headers.get("Cookie") || "")
    .split(";")
    .map((c) => c.trim())
    .filter((c) => cookieName.test(c));
  if (cookies.length) headers.set("Cookie", cookies.join("; "));
  if (method === "POST") {
    headers.set("Origin", origin);
    headers.set("Content-Type", "application/json");
    headers.set("X-Daymark", "1");
  }
  try {
    const res = await fetch(service + url.pathname, {
      method,
      headers,
      body: method === "POST" ? request.body : null,
      redirect: "manual",
    });
    if (res.status >= 300 && res.status < 400) return fail(503);
    const out = new Headers();
    for (const name of [
      "Content-Type",
      "Cache-Control",
      "Content-Security-Policy",
      "X-Content-Type-Options",
      "X-Frame-Options",
      "X-Robots-Tag",
      "Referrer-Policy",
      "Cross-Origin-Opener-Policy",
      "Cross-Origin-Resource-Policy",
      "Permissions-Policy",
    ]) {
      if (res.headers.has(name)) out.set(name, res.headers.get(name));
    }
    if (!out.has("Content-Security-Policy")) return fail(503);
    const setCookies =
      typeof res.headers.getSetCookie === "function"
        ? res.headers.getSetCookie()
        : res.headers.getAll("Set-Cookie");
    for (const line of setCookies) {
      if (
        /^__Host-daymark-(session|challenge)=([a-f0-9]{64})?; Path=\/; Max-Age=\d+; Secure; HttpOnly; SameSite=Lax$/.test(
          line,
        )
      )
        out.append("Set-Cookie", line);
    }
    return new Response(res.body, { status: res.status, headers: out });
  } catch {
    return fail(503);
  }
}
