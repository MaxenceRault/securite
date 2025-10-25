import crypto from "crypto";

export function makePwdv(passwordHash: string, secret: string) {
  return crypto.createHmac("sha256", secret).update(passwordHash).digest("hex");
}
