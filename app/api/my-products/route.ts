import { NextResponse } from "next/server";
import { authorizeRequest } from "@/lib/authorizer";
import { supabaseServer } from "@/lib/supabaseServer";

export const runtime = "nodejs";

export async function GET(req: Request) {
  try {
    const me = await authorizeRequest(req);
    const supabase = supabaseServer();

    const { data, error } = await supabase
      .from("products")
      .select("id, created_at, shopify_id, created_by, sales_count")
      .eq("created_by", Number(me.id))
      .order("created_at", { ascending: false });

    if (error) {
      return NextResponse.json({ error: "Erreur récupération produits" }, { status: 500 });
    }

    return NextResponse.json({ products: data ?? [] }, { status: 200 });
  } catch (e: any) {
    return NextResponse.json({ error: e?.message ?? "Unauthorized" }, { status: e?.status ?? 401 });
  }
}
