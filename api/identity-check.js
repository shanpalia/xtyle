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

function containsExactEmail(value, email) {
  const target = String(email || "").trim().toLowerCase();
  if (!target) return false;
  const text = String(value || "").toLowerCase();
  let decoded = text;
  try { decoded = decodeURIComponent(text); } catch {}
  return text.includes(target) || decoded.includes(target);
}

async function searchPublicEmailFootprint(email, isAdmin = false) {
  // Exact-email evidence and public-profile discovery are separate searches.
  // The email local-part is only a search clue, never proof of account ownership.
  const query = '"' + email + '"';
  const localPart = String(email).split("@")[0].toLowerCase();
  const discoveryTerms = [...new Set([localPart, localPart.replace(/[._-]+/g, " "), localPart.replace(/[0-9]+$/g, "")].map(x => x.trim()).filter(x => x.length >= 3))];
  const discoveryQuery = discoveryTerms.map(x => '"' + x + '"').join(" OR ");
  const providers = [
    {
      name: "Tavily",
      key: process.env.TAVILY_API_KEY,
      run: async (key, searchQuery = query) => {
        const r = await fetch("https://api.tavily.com/search", {
          method: "POST",
          headers: { Authorization: "Bearer " + key, "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify({ query: searchQuery, search_depth: "basic", max_results: 20, include_answer: false }),
          signal: AbortSignal.timeout(10000)
        });
        const d = await r.json().catch(() => ({}));
        return { response: r, items: d.results || [], getTitle: x => x.title, getUrl: x => x.url, getSnippet: x => x.content };
      }
    },
    {
      name: "Brave Search",
      key: process.env.BRAVE_SEARCH_API_KEY,
      run: async (key, searchQuery = query) => {
        const u = new URL("https://api.search.brave.com/res/v1/web/search");
        u.searchParams.set("q", searchQuery); u.searchParams.set("count", "20"); u.searchParams.set("safesearch", "strict");
        const r = await fetch(u, { headers: { Accept: "application/json", "X-Subscription-Token": key }, signal: AbortSignal.timeout(10000) });
        const d = await r.json().catch(() => ({}));
        return { response: r, items: d.web?.results || [], getTitle: x => x.title, getUrl: x => x.url, getSnippet: x => x.description };
      }
    },
    {
      name: "Serper",
      key: process.env.SERPER_API_KEY,
      run: async (key, searchQuery = query) => {
        const r = await fetch("https://google.serper.dev/search", {
          method: "POST", headers: { "X-API-KEY": key, "Content-Type": "application/json" },
          body: JSON.stringify({ q: searchQuery, num: 20 }), signal: AbortSignal.timeout(10000)
        });
        const d = await r.json().catch(() => ({}));
        return { response: r, items: d.organic || [], getTitle: x => x.title, getUrl: x => x.link, getSnippet: x => x.snippet };
      }
    },
    {
      name: "Exa",
      key: process.env.EXA_API_KEY,
      run: async (key, searchQuery = query) => {
        const r = await fetch("https://api.exa.ai/search", {
          method: "POST", headers: { "x-api-key": key, "Content-Type": "application/json" },
          body: JSON.stringify({ query: searchQuery, type: "auto", numResults: 20 }), signal: AbortSignal.timeout(10000)
        });
        const d = await r.json().catch(() => ({}));
        return { response: r, items: d.results || [], getTitle: x => x.title, getUrl: x => x.url, getSnippet: x => x.text || x.highlights?.join(" ") || "" };
      }
    },
    {
      name: "Firecrawl",
      key: process.env.FIRECRAWL_API_KEY,
      run: async (key, searchQuery = query) => {
        const r = await fetch("https://api.firecrawl.dev/v2/search", {
          method: "POST", headers: { Authorization: "Bearer " + key, "Content-Type": "application/json" },
          body: JSON.stringify({ query: searchQuery, limit: 20, sources: ["web"] }), signal: AbortSignal.timeout(12000)
        });
        const d = await r.json().catch(() => ({}));
        return { response: r, items: d.data?.web || d.data || [], getTitle: x => x.title, getUrl: x => x.url, getSnippet: x => x.description || x.markdown || "" };
      }
    },
    {
      name: "SerpApi",
      key: process.env.SERPAPI_API_KEY,
      run: async (key, searchQuery = query) => {
        const u = new URL("https://serpapi.com/search.json");
        u.searchParams.set("engine", "google"); u.searchParams.set("q", searchQuery); u.searchParams.set("num", "20"); u.searchParams.set("api_key", key);
        const r = await fetch(u, { headers: { Accept: "application/json" }, signal: AbortSignal.timeout(12000) });
        const d = await r.json().catch(() => ({}));
        return { response: r, items: d.organic_results || [], getTitle: x => x.title, getUrl: x => x.link, getSnippet: x => x.snippet };
      }
    }
  ].filter((p) => typeof p.key === "string" && p.key.trim() && (p.name !== "Tavily" || isAdmin));

  if (!providers.length) {
    return {
      status: "not_configured",
      message: "Add one or more search keys in Vercel: TAVILY_API_KEY, BRAVE_SEARCH_API_KEY, SERPER_API_KEY, EXA_API_KEY, FIRECRAWL_API_KEY, SERPAPI_API_KEY.",
      results: [], platforms: [], providers_configured: 0
    };
  }

  const platformRules = [
    { platform: "GitHub", hosts: ["github.com"], path: /^\/([^/]+)(?:\/|$)/i, skip: ["search","topics","collections","orgs","features","settings","marketplace","sponsors"] },
    { platform: "Facebook", hosts: ["facebook.com","www.facebook.com","m.facebook.com"], path: /^\/([^/?#]+)/i, skip: ["search","groups","watch","events","hashtag","marketplace","share"] },
    { platform: "Instagram", hosts: ["instagram.com","www.instagram.com"], path: /^\/([^/?#]+)/i, skip: ["p","reel","reels","stories","explore","accounts"] },
    { platform: "X", hosts: ["x.com","www.x.com","twitter.com","www.twitter.com"], path: /^\/([^/?#]+)/i, skip: ["search","i","intent","home","explore"] },
    { platform: "TikTok", hosts: ["tiktok.com","www.tiktok.com"], path: /^\/@([^/?#]+)/i, skip: [] },
    { platform: "YouTube", hosts: ["youtube.com","www.youtube.com","m.youtube.com"], path: /^\/@([^/?#]+)/i, skip: ["results","feed","watch","shorts"] },
    { platform: "Reddit", hosts: ["reddit.com","www.reddit.com","old.reddit.com"], path: /^\/(?:user|u)\/([^/?#]+)/i, skip: [] },
    { platform: "LinkedIn", hosts: ["linkedin.com","www.linkedin.com"], path: /^\/in\/([^/?#]+)/i, skip: [] },
    { platform: "Pinterest", hosts: ["pinterest.com","www.pinterest.com"], path: /^\/([^/?#]+)/i, skip: ["pin","search","ideas","today"] },
    { platform: "Threads", hosts: ["threads.net","www.threads.net"], path: /^\/@([^/?#]+)/i, skip: [] },
    { platform: "Snapchat", hosts: ["snapchat.com","www.snapchat.com"], path: /^\/add\/([^/?#]+)/i, skip: [] },
    { platform: "Telegram", hosts: ["t.me","telegram.me"], path: /^\/([^/?#]+)/i, skip: ["s","share","joinchat","proxy"] },
    { platform: "Medium", hosts: ["medium.com","www.medium.com"], path: /^\/@([^/?#]+)/i, skip: [] },
    { platform: "Quora", hosts: ["quora.com","www.quora.com"], path: /^\/profile\/([^/?#]+)/i, skip: [] },
    { platform: "Twitch", hosts: ["twitch.tv","www.twitch.tv"], path: /^\/([^/?#]+)/i, skip: ["directory","videos","downloads","settings"] },
    { platform: "GitLab", hosts: ["gitlab.com","www.gitlab.com"], path: /^\/([^/?#]+)/i, skip: ["explore","users","groups","help","search"] },
    { platform: "Behance", hosts: ["behance.net","www.behance.net"], path: /^\/([^/?#]+)/i, skip: ["search","gallery"] },
    { platform: "Dribbble", hosts: ["dribbble.com","www.dribbble.com"], path: /^\/([^/?#]+)/i, skip: ["shots","search","jobs"] },
    { platform: "Bluesky", hosts: ["bsky.app"], path: /^\/profile\/([^/?#]+)/i, skip: [] },
    { platform: "Vimeo", hosts: ["vimeo.com","www.vimeo.com"], path: /^\/([^/?#]+)/i, skip: ["search","categories","channels"] },
    { platform: "SoundCloud", hosts: ["soundcloud.com","www.soundcloud.com"], path: /^\/([^/?#]+)/i, skip: ["discover","search","charts","stream"] },
    { platform: "Flickr", hosts: ["flickr.com","www.flickr.com"], path: /^\/people\/([^/?#]+)/i, skip: [] },
    { platform: "Patreon", hosts: ["patreon.com","www.patreon.com"], path: /^\/([^/?#]+)/i, skip: ["login","sign-up","explore","posts"] },
    { platform: "Substack", hosts: ["substack.com"], path: /^\/([^/?#]+)/i, skip: ["search","subscribe"] },
    { platform: "Dev.to", hosts: ["dev.to"], path: /^\/([^/?#]+)/i, skip: ["tags","top","pod","readinglist"] },
    { platform: "CodePen", hosts: ["codepen.io","www.codepen.io"], path: /^\/([^/?#]+)/i, skip: ["search","pen","collection"] },
    { platform: "Product Hunt", hosts: ["producthunt.com","www.producthunt.com"], path: /^\/@([^/?#]+)/i, skip: [] }
  ];

  const attempts = [];
  for (const provider of providers) {
    try {
      const result = await provider.run(provider.key);
      if (!result.response.ok) {
        attempts.push({ provider: provider.name, status: "failed", http_status: result.response.status });
        continue;
      }
      const results = (result.items || []).map((item) => {
        const url = String(result.getUrl(item) || "");
        return {
          title: String(result.getTitle(item) || "").slice(0, 240),
          url,
          snippet: String(result.getSnippet(item) || "").slice(0, 500),
          source: (() => { try { return new URL(url).hostname; } catch { return ""; } })()
        };
      }).filter((item) =>
        /^https?:\/\//i.test(item.url) &&
        [item.title, item.snippet, item.url].some((value) => containsExactEmail(value, email))
      ).slice(0, 20);

      // Run a second, broader public search using only the email local-part as a clue.
      // Keep these results separate from exact-email matches.
      let discoveryRaw = [];
      try {
        const discovery = await provider.run(provider.key, discoveryQuery);
        if (discovery.response.ok) discoveryRaw = (discovery.items || []).map((item) => ({
          title: String(discovery.getTitle(item) || "").slice(0, 240),
          url: String(discovery.getUrl(item) || ""),
          snippet: String(discovery.getSnippet(item) || "").slice(0, 500),
          source: (() => { try { return new URL(String(discovery.getUrl(item) || "")).hostname; } catch { return ""; } })()
        })).filter(item => /^https?:\\/\\//i.test(item.url)).slice(0, 50);
      } catch {}

      const discoveryPlatforms = platformRules.map((rule) => {
        const matches = discoveryRaw.filter((item) => {
          try {
            const u = new URL(item.url);
            return rule.hosts.includes(u.hostname.toLowerCase()) &&
              rule.path.test(u.pathname) &&
              !rule.skip.includes((u.pathname.split("/").filter(Boolean)[0] || "").replace(/^@/, "").toLowerCase());
          } catch { return false; }
        }).map((item) => {
          const u = new URL(item.url);
          const match = u.pathname.match(rule.path);
          return {
            title: item.title, url: item.url, snippet: item.snippet,
            username: match?.[1] || null, source: item.source,
            verification: "public_profile_unverified"
          };
        }).filter(item => item.username).slice(0, 5);
        return { platform: rule.platform, status: matches.length ? "found" : "no_public_result", matches };
      });

      const platforms = platformRules.map((rule) => {
        const matches = results.filter((item) => {
          try {
            const u = new URL(item.url);
            return rule.hosts.includes(u.hostname.toLowerCase()) && rule.path.test(u.pathname) &&
              !rule.skip.includes((u.pathname.split("/").filter(Boolean)[0] || "").replace(/^@/, "").toLowerCase()) &&
              (item.title + " " + item.snippet + " " + item.url).toLowerCase().includes(email.toLowerCase());
          } catch { return false; }
        }).map((item) => {
          const u = new URL(item.url);
          const match = u.pathname.match(rule.path);
          return { title: item.title, url: item.url, snippet: item.snippet, username: match?.[1] || null, source: item.source };
        }).slice(0, 5);
        return { platform: rule.platform, status: matches.length ? "found" : "not_found_in_search", matches };
      });

      return {
        status: "checked", provider: provider.name, query, result_count: results.length,
        results, platforms,
        public_username_discovery: {
          status: "checked",
          query: discoveryQuery,
          search_terms: discoveryTerms,
          note: "These are public search results found using email local-part terms. They are not confirmed to belong to the email owner.",
          result_count: discoveryRaw.length,
          platforms: discoveryPlatforms,
          results: discoveryRaw.slice(0, 30)
        },
        fallback_attempts: attempts,
        providers_configured: providers.length
      };
    } catch {
      attempts.push({ provider: provider.name, status: "network_error" });
    }
  }
  return {
    status: "lookup_unavailable",
    message: "All configured public search providers are temporarily unavailable or have rejected the request.",
    results: [], platforms: [], fallback_attempts: attempts,
    providers_configured: providers.length
  };
}

async function checkEmail(email, isAdmin = false) {
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
    return { status: "invalid", message: "Invalid email address format." };
  }
  const domain = email.split("@")[1].toLowerCase();
  const [mx, txt, dmarc, footprint] = await Promise.all([
    dnsRecords(domain, "MX"),
    dnsRecords(domain, "TXT"),
    dnsRecords("_dmarc." + domain, "TXT"),
    searchPublicEmailFootprint(email, isAdmin)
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
      note: "Exact Email Matches only include pages containing the full email. Public Username Discovery separately searches public pages using terms derived from the email local-part; those profiles are unverified and are not proof of ownership.",
      live_search: footprint,
      links: [
        { platform: "Web", url: "https://www.google.com/search?q=" + encodeURIComponent('"' + email + '"') },
        { platform: "GitHub", url: "https://github.com/search?q=" + encodeURIComponent('"' + email + '"') + "&type=code" },
        { platform: "Facebook public pages", url: "https://www.google.com/search?q=" + encodeURIComponent('site:facebook.com "' + email + '"') },
        { platform: "Instagram public pages", url: "https://www.google.com/search?q=" + encodeURIComponent('site:instagram.com "' + email + '"') },
        { platform: "X public posts", url: "https://www.google.com/search?q=" + encodeURIComponent('site:x.com "' + email + '"') },
        { platform: "TikTok public pages", url: "https://www.google.com/search?q=" + encodeURIComponent('site:tiktok.com "' + email + '"') },
        { platform: "YouTube public pages", url: "https://www.google.com/search?q=" + encodeURIComponent('site:youtube.com "' + email + '"') },
        { platform: "Reddit public posts", url: "https://www.google.com/search?q=" + encodeURIComponent('site:reddit.com "' + email + '"') },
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


async function checkWebsite(input) {
  let parsed;
  try { parsed = new URL(input.includes("://") ? input : "https://" + input); }
  catch { return { status: "invalid", message: "Enter a valid public website domain or URL." }; }
  if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname || parsed.username || parsed.password) {
    return { status: "invalid", message: "Enter a valid public HTTP/HTTPS website." };
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") ||
      /^(127\.|10\.|192\.168\.|169\.254\.|0\.)/.test(host) ||
      /^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(host) || host.includes(":")) {
    return { status: "invalid", message: "Private or local network targets are not accepted." };
  }
  const domain = host.replace(/^www\./, "");
  const [a, aaaa, mx, txt, ns, rdap] = await Promise.all([
    dnsRecords(domain, "A"), dnsRecords(domain, "AAAA"), dnsRecords(domain, "MX"),
    dnsRecords(domain, "TXT"), dnsRecords(domain, "NS"),
    (async () => {
      try {
        const response = await fetch("https://rdap.org/domain/" + encodeURIComponent(domain), { headers: { Accept: "application/rdap+json" }, signal: AbortSignal.timeout(8000) });
        if (!response.ok) return { status: response.status === 404 ? "not_found" : "lookup_unavailable" };
        const data = await response.json();
        return { status: "found", ldhName: data.ldhName, handle: data.handle, events: (data.events || []).slice(0, 5), nameservers: (data.nameservers || []).map((n) => n.ldhName).filter(Boolean).slice(0, 10) };
      } catch { return { status: "lookup_unavailable" }; }
    })()
  ]);
  const spf = txt.records.filter((r) => /v=spf1/i.test(r));
  return {
    status: "checked", type: "website", input, domain,
    dns: { A: a, AAAA: aaaa, MX: mx, TXT: txt, NS: ns, spf: { status: spf.length ? "found" : "not_found", records: spf } },
    registration: rdap,
    public_checks: [
      { name: "HTTPS URL", status: parsed.protocol === "https:" ? "https_scheme_used" : "http_only", url: parsed.origin },
      { name: "Security headers / TLS", status: "not_checked", note: "A browser-side or external security audit is not performed by this DNS/RDAP check." }
    ],
    public_search: "https://www.google.com/search?q=" + encodeURIComponent("site:" + domain),
    limits: "DNS and RDAP records are public technical metadata. They do not prove that a website is safe or malicious.",
    checked_at: new Date().toISOString()
  };
}

async function checkThreat(input) {
  const value = input.trim();
  if (!value || value.length > 2048) return { status: "invalid", message: "Enter a public URL, domain, or file hash." };
  let kind = "hash";
  let normalized = value;
  if (/^[a-f0-9]{32}$/i.test(value) || /^[a-f0-9]{40}$/i.test(value) || /^[a-f0-9]{64}$/i.test(value)) {
    kind = "hash";
  } else {
    try {
      const parsed = new URL(value.includes("://") ? value : "https://" + value);
      if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname || parsed.username || parsed.password) throw new Error("invalid");
      const host = parsed.hostname.toLowerCase();
      if (host === "localhost" || host.endsWith(".local") || /^(127\.|10\.|192\.168\.|169\.254\.)/.test(host)) throw new Error("private");
      kind = parsed.pathname === "/" && !parsed.search ? "domain" : "url";
      normalized = parsed.href;
    } catch {
      return { status: "invalid", message: "Enter a valid public URL, domain, or MD5/SHA1/SHA256 hash." };
    }
  }
  let result = { status: "not_configured", note: "Public URLhaus lookup is only available for URLs/domains, not hashes." };
  if (kind !== "hash") {
    try {
      const body = new URLSearchParams();
      body.set("url", normalized);
      const response = await fetch("https://urlhaus-api.abuse.ch/v1/url/", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
        body,
        signal: AbortSignal.timeout(10000)
      });
      if (!response.ok) result = { status: "lookup_unavailable", http_status: response.status };
      else {
        const data = await response.json();
        result = data.query_status === "ok"
          ? { status: "listed", source: "URLhaus", url_status: data.url_status, threat: data.threat, date_added: data.date_added, tags: data.tags, reporter: data.reporter }
          : { status: data.query_status === "no_results" ? "not_listed" : "lookup_unavailable", source: "URLhaus", query_status: data.query_status };
      }
    } catch { result = { status: "lookup_unavailable", source: "URLhaus" }; }
  }
  return {
    status: "checked", type: "threat", input: value, indicator_type: kind,
    public_threat_intelligence: result,
    additional_public_search: "https://www.google.com/search?q=" + encodeURIComponent('"' + value + '" scam OR phishing OR malware'),
    interpretation: result.status === "listed" ? "This indicator appears in the selected public threat feed. Treat it as a warning and verify with additional sources." :
      result.status === "not_listed" ? "No matching entry was returned by URLhaus. This does not prove the indicator is safe." :
      "The public threat lookup could not provide a verdict. Do not interpret this as safe.",
    checked_at: new Date().toISOString()
  };
}


async function verifyFirebaseUser(req) {
  const authorization = req.headers?.authorization || "";
  const match = authorization.match(/^Bearer\s+(.+)$/i);
  if (!match) return false;
  const apiKey = process.env.FIREBASE_WEB_API_KEY;
  if (!apiKey) return null;
  try {
    const response = await fetch("https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" + encodeURIComponent(apiKey), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ idToken: match[1] }),
      signal: AbortSignal.timeout(8000)
    });
    if (!response.ok) return false;
    const data = await response.json();
    const uid = data.users?.[0]?.localId;
    return uid || null;
  } catch {
    return false;
  }
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: true, message: "Method not allowed" });
  }
  const type = req.body?.type;
  const value = typeof req.body?.value === "string" ? req.body.value.trim() : "";
  try {
    const telegramSecret = req.headers?.["x-xtyle-telegram-secret"] || "";
    const telegramAuthorized = Boolean(
      process.env.XTYLE_TELEGRAM_INTERNAL_SECRET &&
      telegramSecret &&
      telegramSecret === process.env.XTYLE_TELEGRAM_INTERNAL_SECRET
    );
    const authenticatedUid = telegramAuthorized ? null : await verifyFirebaseUser(req);
    if (!telegramAuthorized && !authenticatedUid) return res.status(401).json({ error: true, status: "authentication_required", message: "Sign in with Google to use Xtyle." });
    const allowedUids = (process.env.ADMIN_UIDS || "").split(",").map((x) => x.trim()).filter(Boolean);
    const isAdmin = telegramAuthorized || allowedUids.includes(authenticatedUid);
    if (type === "email") {
      const result = await checkEmail(value, isAdmin);
      return res.status(result.status === "invalid" ? 400 : 200).json(result);
    }
    if (type === "username") {
      const result = await checkUsername(value);
      return res.status(result.status === "invalid" ? 400 : 200).json(result);
    }
    if (type === "website") {
      const result = await checkWebsite(value);
      return res.status(result.status === "invalid" ? 400 : 200).json(result);
    }
    if (type === "threat") {
      const result = await checkThreat(value);
      return res.status(result.status === "invalid" ? 400 : 200).json(result);
    }
    return res.status(400).json({ error: true, status: "invalid", message: "Unsupported check type. Choose email, username, website or threat." });
  } catch {
    return res.status(502).json({ error: true, status: "lookup_failed", message: "Public lookup service is temporarily unavailable. Please try again." });
  }
}
