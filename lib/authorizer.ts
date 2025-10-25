import jwt from "jsonwebtoken";
import crypto from "crypto";
import { supabaseServer } from "@/lib/supabaseServer";

export type AuthUser = {
  id: number | string;
  name: string | null;
  email: string;
  created_at: string;
  role_id: number | null;
};

function makePwdv(passwordHash: string, secret: string) {
  return crypto.createHmac("sha256", secret).update(passwordHash).digest("hex");
}

function getBearer(req: Request) {
  const auth = req.headers.get("authorization") || "";
  const [scheme, token] = auth.split(" ");
  if (scheme?.toLowerCase() !== "bearer" || !token) return null;
  return token;
}

export async function authorizeRequest(req: Request): Promise<AuthUser> {
  const supabase = supabaseServer();

  // headers éventuellement posés par le middleware
  const hdrUserId = req.headers.get("x-user-id");
  const hdrAuthMethod = (req.headers.get("x-auth-method") || "").toLowerCase();

  // Si le middleware a identifié un user…
  if (hdrUserId) {
    // On récupère le user AVEC le hash du mot de passe pour pouvoir vérifier pwdv
    const { data: user, error } = await supabase
      .from("users")
      .select("id, name, email, created_at, role_id, password")
      .eq("id", Number(hdrUserId))
      .maybeSingle();

    if (error) {
      throw Object.assign(new Error("Database error"), { status: 500, details: error.message });
    }
    if (!user) {
      throw Object.assign(new Error("User not found"), { status: 404 });
    }

    // Si l’auth vient d’un JWT, on vérifie la signature ET le pwdv
    const bearer = getBearer(req);
    if (hdrAuthMethod === "jwt" || bearer) {
      const token = bearer;
      if (!token) {
        throw Object.assign(new Error("Missing Authorization token"), { status: 401 });
      }
      let payload: any;
      try {
        payload = jwt.verify(token, process.env.JWT_SECRET!);
      } catch {
        throw Object.assign(new Error("Invalid or expired token"), { status: 401 });
      }

      // Vérif pwdv (invalidation immédiate après changement de mot de passe)
      const currentPwdv = makePwdv(user.password, process.env.JWT_SECRET!);
      if (payload?.pwdv !== currentPwdv) {
        throw Object.assign(new Error("Password changed — token invalid"), { status: 401 });
      }
    }
    // Si l’auth vient d’une API key, pas de pwdv à vérifier (normal)
    delete (user as any).password;
    return user as AuthUser;
  }

  // Sinon: pas de headers middleware → mode JWT classique
  const token = getBearer(req);
  if (!token) {
    throw Object.assign(new Error("Missing or invalid Authorization header"), { status: 401 });
  }

  let payload: any;
  try {
    payload = jwt.verify(token, process.env.JWT_SECRET!);
  } catch {
    throw Object.assign(new Error("Invalid or expired token"), { status: 401 });
  }

  const sub = payload?.sub;
  if (!sub) {
    throw Object.assign(new Error("Token missing subject"), { status: 401 });
  }

  const idAsNumber = Number(sub);
  const filter = Number.isFinite(idAsNumber)
    ? { key: "id", value: idAsNumber }
    : { key: "id", value: sub as string };

  const { data: user, error } = await supabase
    .from("users")
    .select("id, name, email, created_at, role_id, password")
    .eq(filter.key, filter.value)
    .maybeSingle();

  if (error) {
    throw Object.assign(new Error("Database error"), { status: 500, details: error.message });
  }
  if (!user) {
    throw Object.assign(new Error("User not found"), { status: 404 });
  }

  // Vérif pwdv ici aussi
  const currentPwdv = makePwdv(user.password, process.env.JWT_SECRET!);
  if (payload?.pwdv !== currentPwdv) {
    throw Object.assign(new Error("Password changed — token invalid"), { status: 401 });
  }

  delete (user as any).password;
  return user as AuthUser;
}
