import dotenv from "dotenv";
import express from "express";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createServer as createViteServer } from "vite";

dotenv.config();
const app = express();
const port = Number(process.env.PORT) || 3000;
const root = path.dirname(fileURLToPath(import.meta.url));
app.use(express.json({ limit: "16kb" }));

app.post("/api/number-info", (req, res) => {
  const raw = typeof req.body?.number === "string" ? req.body.number : "";
  const number = raw.replace(/\D/g, "");
  if (!/^[6-9]\d{9}$/.test(number)) {
    return res.status(400).json({ error: true, status: "invalid", message: "Enter a valid 10-digit Indian mobile-number format beginning with 6, 7, 8, or 9." });
  }
  return res.json({
    status: "format_valid", country: "India", country_code: "+91",
    national_number: number, format: `+91 ${number.slice(0, 5)} ${number.slice(5)}`,
    privacy: "No subscriber lookup was performed. Ownership, operator, location, and identity are not verified.",
    checked_at: new Date().toISOString()
  });
});


app.post("/api/identity-check", (req, res) => {
  const type = req.body?.type;
  const value = typeof req.body?.value === "string" ? req.body.value.trim() : "";
  if (type === "email") {
    const valid = value.length <= 254 && /^[^\\s@]+@[^\\s@]+\\.[^\\s@]{2,}$/.test(value);
    if (!valid) return res.status(400).json({ error: true, status: "invalid", message: "Invalid email address format." });
    const domain = value.split("@")[1].toLowerCase();
    return res.json({
      status: "format_valid", type: "email", email: value,
      domain, checks: { syntax: "valid", domain_mx: "not_checked", mailbox_exists: "not_checked" },
      privacy: "No mailbox login, private account data, owner identity, or breach-database search was performed.",
      checked_at: new Date().toISOString()
    });
  }
  if (type === "username") {
    const username = value.replace(/^@/, "");
    if (!/^[A-Za-z0-9._-]{3,30}$/.test(username)) {
      return res.status(400).json({ error: true, status: "invalid", message: "Username must be 3–30 characters using letters, numbers, dot, underscore or hyphen." });
    }
    const encoded = encodeURIComponent(username);
    return res.json({
      status: "format_valid", type: "username", username,
      public_profile_templates: [
        { platform: "Instagram", url: `https://www.instagram.com/${encoded}/` },
        { platform: "X", url: `https://x.com/${encoded}` },
        { platform: "GitHub", url: `https://github.com/${encoded}` },
        { platform: "TikTok", url: `https://www.tiktok.com/@${encoded}` }
      ],
      privacy: "These are public profile URL shortcuts only. Account existence and ownership are not verified; no private information is retrieved.",
      checked_at: new Date().toISOString()
    });
  }
  return res.status(400).json({ error: true, status: "invalid", message: "Choose email or username." });
});

if (process.env.NODE_ENV === "production") {
  app.use(express.static(path.join(root, "dist")));
  app.get("*", (_req, res) => res.sendFile(path.join(root, "dist", "index.html")));
} else {
  const vite = await createViteServer({ server: { middlewareMode: true }, appType: "spa" });
  app.use(vite.middlewares);
}

app.listen(port, "0.0.0.0", () => console.log(`Xtyle running at http://localhost:${port}`));
