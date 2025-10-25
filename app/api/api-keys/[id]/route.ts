import { NextResponse } from "next/server";
import { authorizeRequest } from "@/lib/authorizer";
import { supabaseServer } from "@/lib/supabaseServer";

export const runtime = "nodejs";
export const revalidate = 0;

// Récupère l'id depuis params, fallback pathname, fallback ?id=
function extractId(req: Request, params?: { id?: string }) {
  const url = new URL(req.url);
  let idStr = (params?.id ?? "").trim();
  if (!idStr) {
    const last = url.pathname.split("/").filter(Boolean).pop();
    if (last && last !== "api-keys") idStr = last;
  }
  if (!idStr) idStr = (url.searchParams.get("id") ?? "").trim();
  const id = Number(idStr);
  if (!Number.isInteger(id) || id <= 0) return null;
  return id;
}

// Debug
export async function GET(req: Request, { params }: { params: { id?: string } }) {
  const id = extractId(req, params);
  return NextResponse.json({ ok: true, id, hint: "DELETE /api/api-keys/:id pour supprimer définitivement" });
}

// OPTIONS (évite 405 si appel depuis navigateur)
export async function OPTIONS() {
  return new NextResponse(null, { status: 204, headers: { Allow: "GET,DELETE,OPTIONS" } });
}

// HARD DELETE
export async function DELETE(req: Request, { params }: { params: { id?: string } }) {
  try {
    const me = await authorizeRequest(req);
    const id = extractId(req, params);
    if (!id) {
      return NextResponse.json({ error: "id invalide (utilise /api/api-keys/1 ou ?id=1)" }, { status: 400 });
    }

    const supabase = supabaseServer();

    // Supprime uniquement la clé qui appartient à l'utilisateur courant
    const { error, count } = await supabase
      .from("api_keys")
      .delete({ count: "exact", head: true })
      .eq("id", id)
      .eq("user_id", Number(me.id));

    if (error) {
      return NextResponse.json({ error: "Erreur suppression clé", details: error.message }, { status: 500 });
    }
    if (!count) {
      return NextResponse.json({ error: "Clé introuvable ou n'appartient pas à l'utilisateur" }, { status: 404 });
    }

    return NextResponse.json({ message: "Clé supprimée définitivement", id }, { status: 200 });
  } catch (e: any) {
    return NextResponse.json({ error: e?.message ?? "Unauthorized" }, { status: e?.status ?? 401 });
  }
}
