/**
 * Privacy-first mobile number format checker.
 * No third-party lookup, subscriber identification, or personal-data enrichment.
 */
async function verifyFirebaseUser(req) {
  const authorization = req.headers?.authorization || "";
  const match = authorization.match(/^Bearer\\s+(.+)$/i);
  const apiKey = process.env.FIREBASE_WEB_API_KEY;
  if (!match || !apiKey) return null;
  try {
    const response = await fetch("https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" + encodeURIComponent(apiKey), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ idToken: match[1] }),
      signal: AbortSignal.timeout(8000)
    });
    if (!response.ok) return null;
    const data = await response.json();
    return data.users?.[0]?.localId || null;
  } catch { return null; }
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: true, message: "Method not allowed" });
  }

  const authenticatedUid = await verifyFirebaseUser(req);
  if (!authenticatedUid) return res.status(401).json({ error: true, status: "authentication_required", message: "Sign in with Google to use Xtyle." });

  const raw = typeof req.body?.number === "string" ? req.body.number : "";
  const number = raw.replace(/\D/g, "");
  if (!/^[6-9]\d{9}$/.test(number)) {
    return res.status(400).json({
      error: true,
      status: "invalid",
      message: "Enter a valid 10-digit Indian mobile-number format beginning with 6, 7, 8, or 9."
    });
  }

  return res.status(200).json({
    status: "format_valid",
    country: "India",
    country_code: "+91",
    national_number: number,
    format: "+91 " + number.slice(0, 5) + " " + number.slice(5),
    privacy: "No subscriber lookup was performed. Ownership, operator, location, and identity are not verified.",
    checked_at: new Date().toISOString()
  });
}
