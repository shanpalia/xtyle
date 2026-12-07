/**
 * Xtyle Telegram email OSINT bot webhook.
 * Restricted to one configured Telegram chat ID; only public search results.
 */
const API_BASE = "https://api.telegram.org";

async function telegram(method, token, body) {
  const response = await fetch(`${API_BASE}/bot${token}/${method}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(10000)
  });
  return response.json().catch(() => ({}));
}

function formatResult(data) {
  if (data?.status !== "checked") return "Lookup unavailable: " + (data?.message || data?.status || "unknown error");
  const live = data.public_search?.live_search || {};
  const exact = (live.results || []).slice(0, 5);
  const discovery = live.public_username_discovery || {};
  const lines = ["🔎 Xtyle Public Email OSINT", "", "Email: " + data.email];
  if (live.provider) lines.push("Provider: " + live.provider);

  if (exact.length) {
    lines.push("", "EXACT EMAIL MATCHES");
    for (const item of exact) lines.push("• " + (item.title || item.source || "Public result") + "\\n" + item.url);
  }

  const foundProfiles = [];
  for (const group of discovery.platforms || []) {
    for (const item of group.matches || []) {
      foundProfiles.push({ platform: group.platform, item });
      if (foundProfiles.length >= 12) break;
    }
    if (foundProfiles.length >= 12) break;
  }
  if (foundProfiles.length) {
    lines.push("", "PUBLIC PROFILE RESULTS (UNVERIFIED)");
    for (const { platform, item } of foundProfiles) {
      lines.push("• " + platform + ": @" + item.username + "\\n" + item.url);
    }
  }

  const checks = [];
  if (data.domain_checks?.mx?.status === "found") checks.push("MX: found");
  if (data.domain_checks?.spf?.status === "found") checks.push("SPF: found");
  if (data.domain_checks?.dmarc?.status === "found") checks.push("DMARC: found");
  if (checks.length) lines.push("", "DOMAIN RECORDS", ...checks);

  if (!exact.length && !foundProfiles.length && !checks.length) {
    return "🔎 Xtyle Public Email OSINT\\nEmail: " + data.email + "\\n\\nIs search mein koi public result nahi mila.";
  }
  lines.push("", "⚠️ Public profile results are possible matches only; they are not verified as belonging to the email owner.");
  return lines.join("\\n").slice(0, 3900);
}

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).send("Method not allowed");
  const webhookSecret = req.headers?.["x-telegram-bot-api-secret-token"] || "";
  if (!process.env.TELEGRAM_BOT_TOKEN || !process.env.TELEGRAM_WEBHOOK_SECRET ||
      webhookSecret !== process.env.TELEGRAM_WEBHOOK_SECRET) {
    return res.status(401).send("Unauthorized");
  }
  const update = req.body || {};
  const message = update.message;
  if (!message?.chat?.id || !message?.text) return res.status(200).json({ ok: true });
  const chatId = String(message.chat.id);
  if (!process.env.TELEGRAM_ADMIN_CHAT_ID || chatId !== String(process.env.TELEGRAM_ADMIN_CHAT_ID)) {
    await telegram("sendMessage", process.env.TELEGRAM_BOT_TOKEN, {
      chat_id: chatId,
      text: "This Xtyle bot is private and not enabled for this Telegram account."
    });
    return res.status(200).json({ ok: true });
  }
  const text = message.text.trim();
  if (text === "/start" || text === "/help") {
    await telegram("sendMessage", process.env.TELEGRAM_BOT_TOKEN, {
      chat_id: chatId,
      text: "Welcome to Xtyle Public Email OSINT.\n\nSend an email address to search public web results and possible public profile usernames.\n\nOnly public information is searched. Possible usernames are unverified clues, not proof of account ownership."
    });
    return res.status(200).json({ ok: true });
  }
  const match = text.match(/^([A-Z0-9.!#$%&'*+/=?^{|}~-]+@[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)+)$/i);
  if (!match) {
    await telegram("sendMessage", process.env.TELEGRAM_BOT_TOKEN, {
      chat_id: chatId, text: "Please send one valid email address, for example: name@example.com"
    });
    return res.status(200).json({ ok: true });
  }
  await telegram("sendChatAction", process.env.TELEGRAM_BOT_TOKEN, { chat_id: chatId, action: "typing" });
  try {
    const host = process.env.VERCEL_PROJECT_PRODUCTION_URL || process.env.VERCEL_URL || "xtyle-pi.vercel.app";
    const base = host.startsWith("http") ? host : "https://" + host;
    const response = await fetch(base + "/api/identity-check", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Xtyle-Telegram-Secret": process.env.XTYLE_TELEGRAM_INTERNAL_SECRET },
      body: JSON.stringify({ type: "email", value: match[1] }),
      signal: AbortSignal.timeout(55000)
    });
    const data = await response.json().catch(() => ({}));
    await telegram("sendMessage", process.env.TELEGRAM_BOT_TOKEN, {
      chat_id: chatId, text: formatResult(data), disable_web_page_preview: true
    });
  } catch {
    await telegram("sendMessage", process.env.TELEGRAM_BOT_TOKEN, {
      chat_id: chatId, text: "Xtyle lookup failed temporarily. Please try again."
    });
  }
  return res.status(200).json({ ok: true });
}
