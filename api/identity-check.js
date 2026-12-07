/**
 * Xtyle public identity checks.
 * Email: syntax + live DNS records + optional Have I Been Pwned breach check.
 * Username: live public GitHub and Reddit account checks.
 * Never attempts private-account access or infers account ownership from an email.
 */
const DNS_ENDPOINT = "https://cloudflare-dns.com/dns-query";

async function dnsRecords(name, type) {
  try {
    const url = new URL(DNS_ENDPOINT);
    url.searchParams.set("name", name);
    url.searchParams.set("type", type);
    const response = await fetch(url, {
      headers: { Accept: "application/dns-json" },
      signal: AbortSignal.timeout(7000)
    });
    if (!response.ok) return { status: "lookup_failed", records: [] };
    const data = await response.json();
    return {
      status: data.Status === 0 ? (data.Answer?.length ? "found" : "no_records") : "dns_error",
      records: (data.Answer || []).map((item) => item.data).slice(0, 12)
    };
  } catch {
    return { status: "lookup_unavailable", records: [] };
  }
}

async function checkEmail(email) {
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
    return { status: "invalid", message: "Invalid email address format." };
  }
  const domain = email.split("@")[1].toLowerCase();
  const [mx, txt, dmarc] = await Promise.all([
    dnsRecords(domain, "MX"),
    dnsRecords(domain, "TXT"),
    dnsRecords("_dmarc." + domain, "TXT")
  ]);
  const spfRecords = txt.records.filter((record) => /v=spf1/i.test(record));
  let breach = { status: "not_configured", message: "Add HIBP_API_KEY in Vercel environment variables to enable breach lookup." };
  if (process.env.HIBP_API_KEY) {
    try {
      const response = await fetch(
        "https://haveibeenpwned.com/api/v3/breachedaccount/" + encodeURIComponent(email) + "?truncateResponse=false",
        {
          headers: {
            "hibp-api-key": process.env.HIBP_API_KEY,
            "user-agent": "Xtyle-OSINT-PaliaAPK-HUB"
          },
          signal: AbortSignal.timeout(10000)
        }
      );
      if (response.status === 200) {
        const breaches = await response.json();
        breach = {
          status: "exposed",
          count: breaches.length,
          breaches: breaches.slice(0, 20).map((item) => ({
            name: item.Name,
            domain: item.Domain,
            breach_date: item.BreachDate,
            data_classes: item.DataClasses
          }))
        };
      } else if (response.status === 404) {
        breach = { status: "no_known_breaches", count: 0 };
      } else if (response.status === 401 || response.status === 403) {
        breach = { status: "api_key_error", message: "HIBP rejected the configured API key." };
      } else {
        breach = { status: "temporarily_unavailable", http_status: response.status };
      }
    } catch {
      breach = { status: "temporarily_unavailable" };
    }
  }
  return {
    status: "checked",
    type: "email",
    email,
    domain,
    domain_checks: {
      mx,
      mail_routing: mx.status === "found" ? "mx_records_found" : "not_confirmed",
      spf: { status: spfRecords.length ? "found" : "not_found", records: spfRecords },
      dmarc
    },
    breach_check: breach,
    public_search: {
      note: "Search links help find public mentions. Search results do not prove account ownership or that a service has registered this email.",
      links: [
        { platform: "Web", url: "https://www.google.com/search?q=" + encodeURIComponent('"' + email + '"') },
        { platform: "GitHub", url: "https://github.com/search?q=" + encodeURIComponent('"' + email + '"') + "&type=code" },
        { platform: "Bing", url: "https://www.bing.com/search?q=" + encodeURIComponent('"' + email + '"') }
      ]
    },
    limits: "Email-to-social account matching is not reliably possible from public data alone. No private account lookup, mailbox login, password access, or owner identification was performed.",
    checked_at: new Date().toISOString()
  };
}

async function checkUsername(value) {
  const username = value.replace(/^@/, "");
  if (!/^[A-Za-z0-9._-]{3,30}$/.test(username)) {
    return { status: "invalid", message: "Username must be 3–30 characters using letters, numbers, dot, underscore or hyphen." };
  }
  const checks = await Promise.all([
    (async () => {
      try {
        const response = await fetch("https://api.github.com/users/" + encodeURIComponent(username), {
          headers: { Accept: "application/vnd.github+json", "User-Agent": "Xtyle-OSINT-PaliaAPK-HUB" },
          signal: AbortSignal.timeout(7000)
        });
        if (response.status === 404) return { platform: "GitHub", status: "not_found" };
        if (!response.ok) return { platform: "GitHub", status: "check_unavailable", http_status: response.status };
        const user = await response.json();
        return {
          platform: "GitHub", status: "found", username: user.login,
          profile_url: user.html_url, public_repos: user.public_repos,
          followers: user.followers, created_at: user.created_at
        };
      } catch { return { platform: "GitHub", status: "check_unavailable" }; }
    })(),
    (async () => {
      try {
        const response = await fetch("https://www.reddit.com/user/" + encodeURIComponent(username) + "/about.json", {
          headers: { Accept: "application/json", "User-Agent": "web:xtyle-osint:v1.0 (by PaliaAPK-HUB)" },
          signal: AbortSignal.timeout(7000)
        });
        if (response.status === 404) return { platform: "Reddit", status: "not_found" };
        if (!response.ok) return { platform: "Reddit", status: "check_unavailable", http_status: response.status };
        const data = await response.json();
        const user = data?.data;
        if (!user?.name) return { platform: "Reddit", status: "not_found" };
        return {
          platform: "Reddit", status: "found", username: user.name,
          profile_url: "https://www.reddit.com/user/" + encodeURIComponent(user.name) + "/",
          created_utc: user.created_utc, link_karma: user.link_karma,
          comment_karma: user.comment_karma, is_gold: Boolean(user.is_gold)
        };
      } catch { return { platform: "Reddit", status: "check_unavailable" }; }
    })()
  ]);
  const templates = [
    { platform: "Instagram", url: "https://www.instagram.com/" + encodeURIComponent(username) + "/" },
    { platform: "X", url: "https://x.com/" + encodeURIComponent(username) },
    { platform: "TikTok", url: "https://www.tiktok.com/@" + encodeURIComponent(username) },
    { platform: "YouTube", url: "https://www.youtube.com/@" + encodeURIComponent(username) },
    { platform: "GitLab", url: "https://gitlab.com/" + encodeURIComponent(username) }
  ];
  return {
    status: "checked",
    type: "username",
    username,
    verified_public_profiles: checks,
    manual_profile_checks: templates.map((item) => ({
      ...item,
      status: "not_checked",
      note: "Open the public profile URL to verify. This platform does not provide a dependable unauthenticated account-existence API."
    })),
    summary: {
      verified_found: checks.filter((item) => item.status === "found").length,
      verified_not_found: checks.filter((item) => item.status === "not_found").length,
      unavailable: checks.filter((item) => item.status === "check_unavailable").length
    },
    limits: "A matching username does not prove that profiles belong to the same person. Only public profile metadata was requested.",
    checked_at: new Date().toISOString()
  };
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: true, message: "Method not allowed" });
  }
  const type = req.body?.type;
  const value = typeof req.body?.value === "string" ? req.body.value.trim() : "";
  try {
    if (type === "email") {
      const result = await checkEmail(value);
      return res.status(result.status === "invalid" ? 400 : 200).json(result);
    }
    if (type === "username") {
      const result = await checkUsername(value);
      return res.status(result.status === "invalid" ? 400 : 200).json(result);
    }
    return res.status(400).json({ error: true, status: "invalid", message: "Choose email or username." });
  } catch {
    return res.status(502).json({ error: true, status: "lookup_failed", message: "Public lookup service is temporarily unavailable. Please try again." });
  }
}
