/**
 * Privacy-first mobile number format checker.
 * No third-party lookup, subscriber identification, or personal-data enrichment.
 */
export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: true, message: "Method not allowed" });
  }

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
