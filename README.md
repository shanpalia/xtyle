# Xtyle — PaliaAPK HUB

A public-source OSINT toolkit by PaliaAPK HUB, developed by ShanPalia.

## Current modules
- **Phone:** Indian mobile-number format validation. No subscriber, owner, operator, or location lookup.
- **Email footprint:** syntax check; live DNS MX, SPF and DMARC records; public web-search links for indexed email mentions across Facebook, Instagram, X, TikTok, YouTube, Reddit and GitHub. Search results are not proof of account registration or ownership.
- **Breach exposure:** optional Have I Been Pwned breach lookup when HIBP_API_KEY is configured in Vercel. Without a key the UI reports not configured.
- **Social username finder:** live public profile checks via GitHub and Reddit APIs; manual public profile links for Instagram, X, TikTok, YouTube and GitLab. Username matches do not establish common ownership.
- **Website intelligence:** public DNS A/AAAA/MX/TXT/NS lookups and RDAP domain-registration metadata.
- **Scam & threat check:** public URLhaus indicator lookup for submitted public URLs/domains. Hashes are accepted as input but are not queried against a hash database in this version; result states this limitation.
- Copyable JSON results, PWA install support, Express local server, Vercel serverless APIs and Capacitor Android project setup.

## Optional breach lookup
1. Obtain an API key from Have I Been Pwned.
2. In Vercel, open Project → Settings → Environment Variables.
3. Add HIBP_API_KEY with the key as its value.
4. Redeploy the Vercel project.

Never put the key in frontend code or commit it to GitHub.

## Run locally
Requires Node.js 20.19+.

```bash
npm install
npm run dev
```
Open http://localhost:3000. For local breach lookup, add HIBP_API_KEY=your_key to a local .env file and do not commit it.

## Deploy to Vercel
- Framework preset: Vite
- Build command: npm run build
- Output directory: dist
- API routes are in the api/ directory.

## Android
```bash
npm install
npx cap add android
npm run build
npx cap sync android
npx cap open android
```
The Android SDK/Gradle build has not been run as part of these source updates.

## Privacy, scope and accuracy
- Only public DNS, RDAP, threat-feed records and public profile metadata/search links are used.
- Email-to-social account matching is not reliably possible from public data alone. Xtyle searches public indexed mentions; it does not claim a social account is registered to an email.
- A matching username across services does not prove profiles belong to the same person.
- A missing result means only that the queried source returned no match; it is not proof that an account or threat does not exist.
- No mailbox login, private-account access, passwords, private messages, phone subscriber records, home addresses, or live locations are accessed.
- Website DNS/RDAP data and a clean URLhaus result do not prove a website is safe.
