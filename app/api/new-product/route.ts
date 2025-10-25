import { NextResponse } from "next/server";
import { authorizeRequest } from "@/lib/authorizer";
import { supabaseServer } from "@/lib/supabaseServer";
import fs from "fs";
import path from "path";

export const runtime = "nodejs";

export async function POST(req: Request) {
  try {
    const me = await authorizeRequest(req);

    let title: string | undefined;
    let price: number | undefined;
    let imageName: string | undefined;

    const contentType = req.headers.get("content-type") || "";
    if (contentType.includes("multipart/form-data")) {
      const formData = await req.formData();
      title = formData.get("title") as string;
      price = Number(formData.get("price"));
      imageName = formData.get("image") as string | undefined;
    } else {
      const body = await req.json();
      title = body.title;
      price = Number(body.price);
      imageName = body.image;
    }

    if (!title || typeof title !== "string") {
      return NextResponse.json({ error: "title (string) requis" }, { status: 400 });
    }
    if (price == null || Number.isNaN(Number(price)) || Number(price) < 0) {
      return NextResponse.json({ error: "price (number >= 0) requis" }, { status: 400 });
    }

    const priceStr = price.toFixed(2);
    const supabase = supabaseServer();

    const { data: role, error: roleErr } = await supabase
      .from("roles")
      .select("can_post_products")
      .eq("id", me.role_id as any)
      .maybeSingle();

    if (roleErr) return NextResponse.json({ error: "Erreur rôle" }, { status: 500 });
    if (!role?.can_post_products) {
      return NextResponse.json({ error: "Forbidden: can_post_products requis" }, { status: 403 });
    }

    let imagePayload: any = null;
    let finalImageUsed: string | null = null;

    try {
      const imagePath = imageName
        ? path.join(process.cwd(), "public", "images", imageName)
        : path.join(process.cwd(), "public", "images", "default.jpg");

      if (fs.existsSync(imagePath)) {
        const buffer = fs.readFileSync(imagePath);
        const base64 = buffer.toString("base64");
        imagePayload = { attachment: base64, filename: path.basename(imagePath) };
        finalImageUsed = path.basename(imagePath);
      } else {
        const defaultPath = path.join(process.cwd(), "public", "images", "default.jpg");
        const buffer = fs.readFileSync(defaultPath);
        const base64 = buffer.toString("base64");
        imagePayload = { attachment: base64, filename: "default.jpg" };
        finalImageUsed = "default.jpg";
      }
    } catch (err) {
      console.error("Erreur image:", err);
    }

    const STORE = process.env.SHOPIFY_STORE_DOMAIN!;
    const ADMIN_TOKEN = process.env.SHOPIFY_ADMIN_TOKEN!;
    const API_VERSION = process.env.SHOPIFY_API_VERSION || "2024-10";

    const productData: any = {
      product: {
        title,
        variants: [{ price: priceStr }],
      },
    };

    if (imagePayload) {
      productData.product.images = [imagePayload];
    }

    const r = await fetch(`https://${STORE}/admin/api/${API_VERSION}/products.json`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Shopify-Access-Token": ADMIN_TOKEN,
      },
      body: JSON.stringify(productData),
    });

    if (!r.ok) {
      let details: any;
      try {
        details = await r.json();
      } catch {
        details = await r.text();
      }
      return NextResponse.json(
        {
          error: "Shopify error",
          status: r.status,
          requested_url: `https://${STORE}/admin/api/${API_VERSION}/products.json`,
          details,
        },
        { status: 502 }
      );
    }

    const shopify = (await r.json()) as { product: { id: number; title: string } };
    const shopifyId = String(shopify.product.id);

    const { data: row, error: insErr } = await supabase
      .from("products")
      .insert({
        shopify_id: shopifyId,
        created_by: Number(me.id),
        sales_count: 0,
      })
      .select("*")
      .single();

    if (insErr) {
      if ((insErr as any).code === "23505") {
        return NextResponse.json(
          { error: "Produit déjà enregistré (shopify_id unique)" },
          { status: 409 }
        );
      }
      return NextResponse.json(
        { error: "Erreur insertion produit", details: insErr.message },
        { status: 500 }
      );
    }

    return NextResponse.json(
      {
        message: "Produit créé",
        image_used: finalImageUsed,
        shopify: { id: shopifyId, title: shopify.product.title },
        product: row,
      },
      { status: 201 }
    );
  } catch (e: any) {
    return NextResponse.json(
      { error: e?.message ?? "Bad Request" },
      { status: e?.status ?? 400 }
    );
  }
}
