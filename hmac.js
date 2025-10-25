const crypto = require("crypto");

const secret = process.env.SHOPIFY_WEBHOOK_SECRET; // ex: shpss_1234567890abcdef
const body = JSON.stringify({
  id: 123456,
  line_items: [
    { product_id: "999", quantity: 2 },
    { product_id: "888", quantity: 1 },
  ],
});

const hmac = crypto.createHmac("sha256", secret).update(body).digest("base64");
console.log(hmac);
