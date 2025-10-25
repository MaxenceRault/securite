import { NextResponse } from "next/server";
import { authorizeRequest } from "@/lib/authorizer";
import { supabaseServer } from "@/lib/supabaseServer";
import bcrypt from "bcrypt";

export const runtime = "nodejs";

type Body = { current_password?: string; new_password?: string };

export async function PATCH(req: Request) {
  try {
    const me = await authorizeRequest(req);
    const { current_password, new_password } = (await req.json()) as Body;

    if (!current_password || !new_password) {
      return NextResponse.json({ error: "current_password et new_password requis" }, { status: 400 });
    }
    if (new_password.length < 8) {
      return NextResponse.json({ error: "new_password doit faire au moins 8 caractères" }, { status: 400 });
    }

    const supabase = supabaseServer();
    const { data: row, error: selErr } = await supabase
      .from("users")
      .select("password")
      .eq("id", me.id)
      .maybeSingle();

    if (selErr) return NextResponse.json({ error: "Erreur serveur" }, { status: 500 });
    if (!row)   return NextResponse.json({ error: "User not found" }, { status: 404 });

    const ok = await bcrypt.compare(current_password, row.password);
    if (!ok) return NextResponse.json({ error: "Mot de passe actuel invalide" }, { status: 401 });

    const hashed = await bcrypt.hash(new_password, 10);
    const { error: updErr } = await supabase
      .from("users")
      .update({ password: hashed })
      .eq("id", me.id);

    if (updErr) return NextResponse.json({ error: "Erreur mise à jour" }, { status: 500 });

    // Dès maintenant, tous les anciens JWT sont invalides (pwdv change)
    return NextResponse.json({ message: "Mot de passe modifié" }, { status: 200 });
  } catch (e: any) {
    const status = e?.status ?? 500;
    return NextResponse.json({ error: e?.message ?? "Server error" }, { status });
  }
}
