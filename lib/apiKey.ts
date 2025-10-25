import crypto from "crypto";

export function generateApiKey(): string {
  return crypto.randomBytes(32).toString("hex");
}

export function hashApiKey(plainKey: string): string {
  const secret = process.env.API_KEY_SECRET!;
  return crypto.createHmac("sha256", secret).update(plainKey).digest("hex");
}

export function safeEqualHex(a: string, b: string): boolean {
  const ba = Buffer.from(a, "hex");
  const bb = Buffer.from(b, "hex");
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}
