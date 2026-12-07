# Xtyle

A responsive, white-theme web app for privacy-first input checks.

## Features
- Indian mobile number format validation (no subscriber lookup)
- Email syntax validation (does not confirm mailbox existence or owner)
- Username format validation with public profile URL shortcuts for Instagram, X, GitHub and TikTok (does not confirm account existence or ownership)
- Copyable JSON results, PWA install support and offline app shell
- Express local server and Vercel serverless API routes
- Capacitor Android project setup

## Run locally
Requires Node.js 20.19+.

```bash
npm install
npm run dev
```
Open http://localhost:3000.

## Deploy website to Vercel
1. Push this folder to a GitHub repository.
2. Import the repository in Vercel.
3. Framework preset: Vite.
4. Build command: `npm run build`.
5. Output directory: `dist`.
6. Deploy. No API keys are required for these privacy-first checks.

## Android
```bash
npm install
npx cap add android
npm run build
npx cap sync android
npx cap open android
```
Build the APK from Android Studio. The Android SDK/Gradle build has not been run in this source package.

## Privacy boundary
Xtyle validates formats and offers public-profile URL shortcuts only. It does not reveal private identities, phone subscriber records, addresses, live locations, mailbox contents, or private account information.
