import { NextResponse } from "next/server";
import { supabaseServer } from "@/lib/supabaseServer";
import bcrypt from "bcrypt";

export const runtime = "nodejs";

type Body = {
  name?: string;
  email?: string;
  password?: string;
};

export async function POST(req: Request) {
  try {
    const { name, email, password } = (await req.json()) as Body;

    if (!name || !email || !password) {
      return NextResponse.json(
        { error: "Les champs name, email et password sont requis." },
        { status: 400 }
      );
    }

    if (password.trim().length < 4) {
      return NextResponse.json(
        { error: "Le mot de passe doit contenir au moins 4 caractères." },
        { status: 400 }
      );
    }

    const supabase = supabaseServer();

    const { data: existing, error: checkError } = await supabase
      .from("users")
      .select("id")
      .eq("email", email)
      .maybeSingle();

    if (checkError) {
      console.error(checkError);
      return NextResponse.json(
        { error: "Erreur serveur lors de la vérification de l'utilisateur." },
        { status: 500 }
      );
    }

    if (existing) {
      return NextResponse.json(
        { error: "Un utilisateur avec cet email existe déjà." },
        { status: 400 }
      );
    }

    const hashed = await bcrypt.hash(password, 10);

    const { data, error } = await supabase.from("users").insert([
      {
        name,
        email,
        password: hashed,
        role_id: 2,
      },
    ]);

    if (error) {
      console.error(error);
      return NextResponse.json(
        { error: "Erreur lors de la création de l'utilisateur." },
        { status: 500 }
      );
    }

    return NextResponse.json(
      {
        message: "Utilisateur créé avec succès.",
        user: {
          name,
          email,
          role_id: 2,
        },
      },
      { status: 201 }
    );
  } catch (e: any) {
    console.error(e);
    return NextResponse.json(
      { error: e?.message ?? "Requête invalide." },
      { status: 400 }
    );
  }
}
