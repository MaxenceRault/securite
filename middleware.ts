import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { jwtVerify } from "jose";

// Routes publiques
const PUBLIC_ROUTES = [
  /^\/api\/health$/,
  /^\/api\/login$/,
  /^\/api\/register$/,
  /^\/api\/webhooks\/shopify-sales$/,
];
const isPublic = (p: string) => PUBLIC_ROUTES.some((r) => r.test(p));

// Permissions par rôle
// ADMIN(1): tout
// USER(2): peut new-product SANS image, pas /users, pas /my-bestsellers
// BAN(3): rien
// PREMIUM(4): new-product (avec image OK), my-bestsellers OK
function checkPermission(role_id: number, method: string, path: string) {
  if (role_id === 3) return false; // BAN

  if (/^\/api\/new-product$/.test(path) && method === "POST") {
    return role_id === 1 || role_id === 2 || role_id === 4; // contrôle fin (image) dans le handler
  }

  if (/^\/api\/my-bestsellers$/.test(path) && method === "GET") {
    return role_id === 1 || role_id === 4; // ADMIN & PREMIUM
  }

  if (role_id === 2 && /^\/api\/users/.test(path)) return false; // USER pas /users

  return true; // ADMIN (1) : accès total ; reste OK
}

/** HMAC de la clé API via Edge WebCrypto -> hex string */
async function hashApiKeyEdge(plain: string): Promise<string> {
  const enc = new TextEncoder();
  const secretBytes = enc.encode(process.env.API_KEY_SECRET!);
  const key = await crypto.subtle.importKey("raw", secretBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(plain));
  const bytes = new Uint8Array(sig);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, "0");
  return hex;
}

export async function middleware(req: NextRequest) {
  const { pathname } = req.nextUrl;
  if (isPublic(pathname)) return NextResponse.next();

  const authHeader = req.headers.get("authorization") || "";
  const apiKeyHeader = req.headers.get("x-api-key") || "";

  let userId: string | number | null = null;
  let role_id = 0;
  let authMethod: "jwt" | "api_key" | null = null;

  // 1) JWT
  const [scheme, token] = authHeader.split(" ");
  if (scheme?.toLowerCase() === "bearer" && token) {
    try {
      const secret = new TextEncoder().encode(process.env.JWT_SECRET!);
      const { payload } = await jwtVerify(token, secret);
      const rid = Number(payload?.role_id ?? 0);
      const sub = payload?.sub as string | undefined;
      if (!sub || !rid) throw new Error("invalid payload");
      userId = sub;
      role_id = rid;
      authMethod = "jwt";
    } catch {
      return NextResponse.json({ error: "Invalid or expired token" }, { status: 401 });
    }
  }

  // 2) API KEY
  if (!authMethod && apiKeyHeader) {
    try {
      const keyHash = await hashApiKeyEdge(apiKeyHeader);
      const select = "id,user_id,revoked_at,users!api_keys_user_id_fkey(role_id)";
      const url = `${process.env.SUPABASE_URL}/rest/v1/api_keys?select=${encodeURIComponent(select)}&key_hash=eq.${keyHash}`;
      const res = await fetch(url, {
        headers: {
          apikey: process.env.SUPABASE_SERVICE_ROLE_KEY!,
          Authorization: `Bearer ${process.env.SUPABASE_SERVICE_ROLE_KEY!}`,
          Accept: "application/json",
        },
        cache: "no-store",
      });
      if (!res.ok) {
        const txt = await res.text();
        return NextResponse.json({ error: "Database error", details: txt }, { status: 500 });
      }
      const rows = (await res.json()) as Array<{ id: number; user_id: number; revoked_at: string | null; users?: { role_id: number | null } | null; }>;
      const row = rows[0];
      if (!row) return NextResponse.json({ error: "Invalid API key" }, { status: 401 });
      if (row.revoked_at) return NextResponse.json({ error: "API key revoked" }, { status: 401 });

      userId = row.user_id;
      role_id = Number(row.users?.role_id ?? 0);

      // Fallback lookup role
      if (!role_id) {
        const urlUser = `${process.env.SUPABASE_URL}/rest/v1/users?select=role_id&id=eq.${userId}`;
        const resUser = await fetch(urlUser, {
          headers: {
            apikey: process.env.SUPABASE_SERVICE_ROLE_KEY!,
            Authorization: `Bearer ${process.env.SUPABASE_SERVICE_ROLE_KEY!}`,
            Accept: "application/json",
          },
          cache: "no-store",
        });
        if (!resUser.ok) {
          const txt = await resUser.text();
          return NextResponse.json({ error: "Database error (user lookup)", details: txt }, { status: 500 });
        }
        const usersRows = (await resUser.json()) as Array<{ role_id: number | null }>;
        role_id = Number(usersRows?.[0]?.role_id ?? 0);
      }

      authMethod = "api_key";
    } catch (e: any) {
      return NextResponse.json({ error: "API key processing error", details: e?.message ?? String(e) }, { status: 500 });
    }
  }

  if (!authMethod) return NextResponse.json({ error: "Missing Authorization or x-api-key" }, { status: 401 });

  if (!checkPermission(role_id, req.method, pathname)) {
    return NextResponse.json({ error: "Forbidden", role_id }, { status: 403 });
  }

  const headers = new Headers(req.headers);
  headers.set("x-user-id", String(userId));
  headers.set("x-user-role-id", String(role_id));
  headers.set("x-auth-method", authMethod);

  return NextResponse.next({ request: { headers } });
}

export const config = { matcher: ["/api/:path*"] };
