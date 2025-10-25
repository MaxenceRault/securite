import { NextResponse } from "next/server";
import { authorizeRequest } from "@/lib/authorizer";

export const runtime = "nodejs";

export async function GET(req: Request) {
  try {
    const user = await authorizeRequest(req);
    return NextResponse.json({ user }, { status: 200 });
  } catch (e: any) {
    const status = e?.status ?? 500;
    const message = e?.message ?? "Server error";
    return NextResponse.json(
      { error: message, details: e?.details },
      { status }
    );
  }
}
