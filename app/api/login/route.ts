import { NextResponse } from "next/server";
import { supabaseServer } from "@/lib/supabaseServer";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import crypto from "crypto";

export const runtime = "nodejs";

const lastAttemptByEmail = new Map<string, number>();
const WINDOW_MS = 5000;
function assertRateLimit(email: string) {
  const now = Date.now();
  const last = lastAttemptByEmail.get(email) ?? 0;
  if (now - last < WINDOW_MS) {
    const retryIn = Math.ceil((WINDOW_MS - (now - last)) / 1000);
    const err: any = new Error(`Trop de tentatives. Réessaie dans ${retryIn}s.`);
    err.status = 429;
    throw err;
  }
  lastAttemptByEmail.set(email, now);
}

function makePwdv(passwordHash: string, secret: string) {
  return crypto.createHmac("sha256", secret).update(passwordHash).digest("hex");
}

type Body = { email?: string; password?: string };

export async function POST(req: Request) {
  try {
    const { email, password } = (await req.json()) as Body;

    if (!email || !password) {
      return NextResponse.json(
        { error: "email et password sont requis" },
        { status: 400 }
      );
    }

    assertRateLimit(email.toLowerCase());
    const supabase = supabaseServer();

    const { data: userRow, error: userErr } = await supabase
      .from("users")
      .select("id, email, password, role_id")
      .eq("email", email)
      .maybeSingle();

    if (userErr) {
      console.error(userErr);
      return NextResponse.json({ error: "Erreur serveur" }, { status: 500 });
    }

    if (!userRow) {
      return NextResponse.json({ error: "Identifiants invalides" }, { status: 401 });
    }

    let roleName: string | null = null;
    let canPostLogin = true;

    if (userRow.role_id != null) {
      const { data: role, error: roleErr } = await supabase
        .from("roles")
        .select("name, can_post_login")
        .eq("id", userRow.role_id)
        .maybeSingle();

      if (roleErr) {
        console.error(roleErr);
        return NextResponse.json({ error: "Erreur serveur" }, { status: 500 });
      }

      roleName = role?.name ?? null;
      if (typeof role?.can_post_login === "boolean") {
        canPostLogin = role.can_post_login;
      }
    }

    if (!canPostLogin) {
      return NextResponse.json({ error: "Account disabled" }, { status: 403 });
    }

    const ok = await bcrypt.compare(password, userRow.password);
    if (!ok) {
      return NextResponse.json({ error: "Identifiants invalides" }, { status: 401 });
    }

    const secret = process.env.JWT_SECRET!;
    const pwdv = makePwdv(userRow.password, secret);
    const token = jwt.sign(
      { sub: String(userRow.id), email: userRow.email, pwdv, role_id: userRow.role_id },
      secret,
      { expiresIn: "1h" }
    );

    return NextResponse.json(
      {
        token,
        token_type: "Bearer",
        expires_in: 3600,
        role: { id: userRow.role_id, name: roleName },
      },
      { status: 200 }
    );
  } catch (e: any) {
    console.error(e);
    const status = e?.status ?? 400;
    return NextResponse.json(
      { error: e?.message ?? "Bad Request" },
      { status }
    );
  }
}
