import { NextResponse } from "next/server";
import { authorizeRequest } from "@/lib/authorizer";
import { supabaseServer } from "@/lib/supabaseServer";

export const runtime = "nodejs";

export async function GET(req: Request) {
  try {
    await authorizeRequest(req);

    const supabase = supabaseServer();
    const { data: users, error } = await supabase
      .from("users")
      .select("id, name, email, created_at")
      .order("id", { ascending: true });

    if (error) {
      console.error(error);
      return NextResponse.json(
        { error: "Erreur lors de la récupération des utilisateurs" },
        { status: 500 }
      );
    }

    return NextResponse.json({ users }, { status: 200 });
  } catch (e: any) {
    console.error(e);
    const status = e?.status ?? 401;
    const message = e?.message ?? "Non autorisé";
    return NextResponse.json({ error: message }, { status });
  }
}
