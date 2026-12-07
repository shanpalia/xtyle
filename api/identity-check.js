/**
 * Privacy-first email syntax and public username profile-link helper.
 * Does not identify account owners, check mailbox existence, or access private data.
 */
export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: true, message: "Method not allowed" });
  }
  const type = req.body?.type;
  const value = typeof req.body?.value === "string" ? req.body.value.trim() : "";

  if (type === "email") {
    if (value.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(value)) {
      return res.status(400).json({ error: true, status: "invalid", message: "Invalid email address format." });
    }
    return res.status(200).json({
      status: "format_valid",
      type: "email",
      email: value,
      domain: value.split("@")[1].toLowerCase(),
      checks: { syntax: "valid", domain_mx: "not_checked", mailbox_exists: "not_checked" },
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
    return res.status(200).json({
      status: "format_valid",
      type: "username",
      username,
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
}
