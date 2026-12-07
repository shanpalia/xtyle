# Xtyle — PaliaAPK HUB

A privacy-first public OSINT toolkit by PaliaAPK HUB, developed by ShanPalia.

## Working checks
- **Phone:** Indian mobile-number format validation only. It does not identify a subscriber, operator, owner, or live location.
- **Email:** syntax validation plus live DNS MX, SPF, and DMARC lookups. Optional Have I Been Pwned breach lookup when an API key is configured. Public web-search links help find indexed mentions; they do not prove account registration or ownership.
- **Username:** live public profile checks against GitHub and Reddit APIs. Instagram, X, TikTok, YouTube, and GitLab links are provided for manual public verification because dependable unauthenticated account-existence APIs are not available for these services.
- Copyable JSON results, PWA install support and offline app shell.
- Express local server, Vercel serverless API routes and Capacitor Android project setup.

## Optional breach lookup
To enable breach checks for email addresses, create a Have I Been Pwned API key and add it in Vercel:
1. Open the Vercel project → Settings → Environment Variables.
2. Add HIBP_API_KEY with your API key.
3. Redeploy the project.

Without this key, DNS and public search checks still work; the breach result clearly reports that it is not configured. Never put the key in frontend code or commit it to GitHub.

## Run locally
Requires Node.js 20.19+.

```bash
npm install
npm run dev
```
Open http://localhost:3000.

For local breach lookup, put HIBP_API_KEY=your_key in a local .env file. Do not commit .env.

## Deploy website to Vercel
1. Import this GitHub repository in Vercel.
2. Framework preset: Vite.
3. Build command: npm run build.
4. Output directory: dist.
5. Deploy. No API key is needed for DNS and public GitHub/Reddit checks.

## Android
```bash
npm install
npx cap add android
npm run build
npx cap sync android
npx cap open android
```
Build the APK from Android Studio. The Android SDK/Gradle build has not been run in this source package.

## Privacy and accuracy
- Xtyle only queries public DNS records and public profile metadata.
- A matching username on two services does not prove that both accounts belong to the same person.
- Email-to-social account matching cannot be reliably established from public data alone. Xtyle does not guess social usernames from an email.
- No mailbox login, private-account access, passwords, private messages, subscriber records, home addresses, or live locations are accessed.
- Breach results depend on the configured provider and its coverage; no result is not proof that an account has never been exposed.
