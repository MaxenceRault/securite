import { NextResponse } from "next/server";
import { authorizeRequest } from "@/lib/authorizer";
import { supabaseServer } from "@/lib/supabaseServer";
import { generateApiKey, hashApiKey } from "@/lib/apiKey";
import { z } from "zod";

export const runtime = "nodejs";

// Schéma Zod minimaliste (mêmes exigences qu’avant, mais proprement validées)
const CreateKeySchema = z.object({
  name: z.string().trim().min(1, "name (string) requis").max(100, "name trop long (max 100)"),
});

export async function POST(req: Request) {
  try {
    const me = await authorizeRequest(req); // JWT requis

    // lecture JSON tolérante
    const raw = await req.json().catch(() => ({}));
    const parsed = CreateKeySchema.safeParse(raw);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Payload invalide", details: parsed.error.flatten().fieldErrors },
        { status: 400 }
      );
    }
    const { name } = parsed.data;

    const plain = generateApiKey();
    const hashed = hashApiKey(plain);
    const last4 = plain.slice(-4);

    const supabase = supabaseServer();
    const { data, error } = await supabase
      .from("api_keys")
      .insert({
        user_id: Number(me.id),
        name,
        key_hash: hashed,
        last4,
      })
      .select("id, created_at, name, last4")
      .single();

    if (error) {
      if ((error as any).code === "23505") {
        return NextResponse.json(
          { error: "Ce nom existe déjà pour cet utilisateur" },
          { status: 409 }
        );
      }
      return NextResponse.json(
        { error: "Erreur création clé", details: error.message },
        { status: 500 }
      );
    }

    // retourne la clé en clair UNE SEULE FOIS
    return NextResponse.json({ api_key: plain, meta: data }, { status: 201 });
  } catch (e: any) {
    return NextResponse.json(
      { error: e?.message ?? "Unauthorized" },
      { status: e?.status ?? 401 }
    );
  }
}

export async function GET(req: Request) {
  try {
    const me = await authorizeRequest(req);
    const supabase = supabaseServer();

    const { data, error } = await supabase
      .from("api_keys")
      .select("id, created_at, name, last4, revoked_at")
      .eq("user_id", Number(me.id))
      .order("created_at", { ascending: false });

    if (error) {
      return NextResponse.json({ error: "Erreur liste clés" }, { status: 500 });
    }

    return NextResponse.json({ keys: data ?? [] }, { status: 200 });
  } catch (e: any) {
    return NextResponse.json(
      { error: e?.message ?? "Unauthorized" },
      { status: e?.status ?? 401 }
    );
  }
}
