import crypto from "crypto";
import { supabaseServer } from "@/lib/supabaseServer";

export const runtime = "nodejs";


const STATIC_HMAC = process.env.STATIC_WEBHOOK_HMAC || "";
const SHOPIFY_SECRET = process.env.SHOPIFY_WEBHOOK_SECRET || ""; 

function hmacBase64(secret: string, data: string) {
  return crypto.createHmac("sha256", secret).update(data, "utf8").digest("base64");
}
function safeEq(a: string, b: string) {
  const A = Buffer.from(a);
  const B = Buffer.from(b);
  return A.length === B.length && crypto.timingSafeEqual(A, B);
}


function verifySignature(rawBody: string, provided: string | null): boolean {
  if (!provided) return false;

  if (STATIC_HMAC && safeEq(provided, STATIC_HMAC)) return true;

  if (SHOPIFY_SECRET) {
    const expected = hmacBase64(SHOPIFY_SECRET, rawBody);
    if (safeEq(provided, expected)) return true;
  }

  return false;
}

export async function POST(req: Request) {
  try {
    const raw = await req.text();

    const sig = req.headers.get("x-shopify-hmac-sha256");
    if (!verifySignature(raw, sig)) {
      return Response.json({ error: "Signature HMAC invalide" }, { status: 401 });
    }

    const topic = (req.headers.get("x-shopify-topic") || "").toLowerCase();
    if (topic && topic !== "orders/create" && topic !== "orders/paid") {
      return Response.json({ ok: true, ignored_topic: topic }, { status: 200 });
    }
    let order: any;
    try {
      order = JSON.parse(raw);
    } catch {
      return Response.json({ error: "JSON invalide" }, { status: 400 });
    }

    const items: any[] = Array.isArray(order?.line_items) ? order.line_items : [];
    const qtyByProduct = new Map<string, number>();
    for (const li of items) {
      const pid = li?.product_id;
      const qty = Number(li?.quantity ?? 0);
      if (!pid || !Number.isFinite(qty) || qty <= 0) continue;
      const key = String(pid);
      qtyByProduct.set(key, (qtyByProduct.get(key) ?? 0) + qty);
    }

    if (qtyByProduct.size === 0) {
      return Response.json({ ok: true, message: "aucun article exploitable" }, { status: 200 });
    }

    const supabase = supabaseServer();
    const updated: Record<string, number> = {};

    for (const [shopifyId, delta] of qtyByProduct) {
      const { error } = await supabase.rpc("increment_product_sales", {
        p_shopify_id: shopifyId,
        p_delta: delta,
      });
      if (!error) {
        updated[shopifyId] = delta;
      } else {
        console.error("RPC increment_product_sales error:", shopifyId, delta, error.message);
      }
    }

    return Response.json({ ok: true, updated }, { status: 200 });
  } catch (e: any) {
    console.error("Webhook error:", e);
    return Response.json({ error: e?.message ?? "Erreur serveur" }, { status: 500 });
  }
}
